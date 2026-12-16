import base64
from pathlib import Path

from cryptography import x509
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from crypto_core import (
    Identity,
    create_root_ca,
    issue_signer_certificate,
    load_certificate,
    load_private_key,
    save_certificate,
    save_private_key,
)
from engine import (
    InvalidPassphraseError,
    MalformedSignatureError,
    sign_document_with_key_file,
    signature_to_json,
    verify_document,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MIN_PASSPHRASE_LENGTH = 8

NOTICES = {
    "ca_created": "Root CA berhasil dibuat. Anda sekarang bisa mendaftarkan signer.",
    "signer_created": (
        "Sertifikat signer berhasil diterbitkan. Unduh signer_key.pem dan "
        "signer_cert.pem di bawah, lalu simpan baik-baik."
    ),
}

CA_FILE = "ca_cert.pem"
SIGNER_KEY_FILE = "signer_key.pem"
SIGNER_CERT_FILE = "signer_cert.pem"


class PortalError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _format_limit(max_bytes: int) -> str:
    if max_bytes >= 1024 * 1024:
        return f"{max_bytes // (1024 * 1024)} MB"
    if max_bytes >= 1024:
        return f"{max_bytes // 1024} KB"
    return f"{max_bytes} byte"


def _sig_filename(document_name: str | None) -> str:
    base = (document_name or "dokumen").replace("\\", "/").split("/")[-1].strip()
    base = base or "dokumen"
    if len(base) > 120:
        base = base[-120:]
    return f"{base}.sig"


def create_app(
    keys_dir: Path | None = None,
    certs_dir: Path | None = None,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
) -> FastAPI:
    keys_dir = Path(keys_dir) if keys_dir is not None else PROJECT_ROOT / "keys"
    certs_dir = Path(certs_dir) if certs_dir is not None else PROJECT_ROOT / "certs"

    app = FastAPI(title="Portal Verifikasi Dokumen & Mini-CA")
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    ca_key_path = keys_dir / "ca_key.pem"
    ca_cert_path = certs_dir / CA_FILE
    signer_key_path = keys_dir / SIGNER_KEY_FILE
    signer_cert_path = certs_dir / SIGNER_CERT_FILE

    def _ca_exists() -> bool:
        return ca_key_path.is_file() and ca_cert_path.is_file()

    def _render(
        request: Request, name: str, status_code: int = 200, **context
    ) -> HTMLResponse:
        ctx = {
            "ca_ready": _ca_exists(),
            "signer_ready": signer_key_path.is_file() and signer_cert_path.is_file(),
        }
        ctx.update(context)
        return templates.TemplateResponse(
            request, name, ctx, status_code=status_code
        )

    async def _read_upload(upload: UploadFile, label: str) -> bytes:
        data = await upload.read(max_upload_bytes + 1)
        if len(data) > max_upload_bytes:
            raise PortalError(
                f"Ukuran file {label} melebihi batas {_format_limit(max_upload_bytes)}.",
                status_code=413,
            )
        return data

    def _download(path: Path, filename: str) -> Response:
        if not path.is_file():
            return Response(
                content="File belum tersedia. Jalankan proses Setup terlebih dahulu.",
                status_code=404,
                media_type="text/plain; charset=utf-8",
            )
        return Response(
            content=path.read_bytes(),
            media_type="application/x-pem-file",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        return _render(
            request,
            "error.html",
            status_code=422,
            error=(
                "Input form tidak lengkap atau formatnya tidak sesuai. Pastikan "
                "semua file dan field wajib sudah diisi."
            ),
            back_url=request.url.path,
        )

    # --- Portal utama -------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return _render(request, "index.html")

    # --- UC-01: Root CA & registrasi signer ---------------------------------

    @app.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request):
        notice = NOTICES.get(request.query_params.get("msg", ""))
        return _render(request, "setup.html", notice=notice)

    @app.post("/setup/ca")
    async def setup_create_ca(
        request: Request,
        common_name: str = Form("Cyber Sec Root CA"),
        organization: str = Form("Cyber Sec"),
    ):
        cn = common_name.strip()
        org = organization.strip()
        if not cn or not org:
            return _render(
                request,
                "setup.html",
                status_code=400,
                error="Common Name dan Organization Root CA wajib diisi.",
            )
        if ca_key_path.exists() or ca_cert_path.exists():
            return _render(
                request,
                "setup.html",
                status_code=409,
                error=(
                    "Root CA sudah ada dan tidak akan ditimpa. Hapus "
                    "keys/ca_key.pem dan certs/ca_cert.pem secara manual jika "
                    "benar-benar ingin membuat ulang."
                ),
            )
        key, cert = create_root_ca(Identity(cn, org))
        keys_dir.mkdir(parents=True, exist_ok=True)
        certs_dir.mkdir(parents=True, exist_ok=True)
        save_private_key(key, ca_key_path)
        save_certificate(cert, ca_cert_path)
        return RedirectResponse("/setup?msg=ca_created", status_code=303)

    @app.post("/setup/signer")
    async def setup_create_signer(
        request: Request,
        common_name: str = Form(...),
        organization: str = Form(...),
        passphrase: str = Form(""),
    ):
        cn = common_name.strip()
        org = organization.strip()
        if not cn or not org:
            return _render(
                request,
                "setup.html",
                status_code=400,
                error="Common Name dan Organization signer wajib diisi.",
            )
        if len(passphrase) < MIN_PASSPHRASE_LENGTH:
            return _render(
                request,
                "setup.html",
                status_code=400,
                error=(
                    f"Passphrase minimal {MIN_PASSPHRASE_LENGTH} karakter agar "
                    "private key signer terlindungi."
                ),
            )
        if not _ca_exists():
            return _render(
                request,
                "setup.html",
                status_code=400,
                error=(
                    "Root CA belum diinisialisasi. Buat Root CA terlebih dahulu "
                    "sebelum mendaftarkan signer."
                ),
            )
        try:
            ca_key = load_private_key(ca_key_path)
            ca_cert = load_certificate(ca_cert_path)
        except (ValueError, TypeError, OSError):
            return _render(
                request,
                "setup.html",
                status_code=400,
                error="File Root CA di server tidak bisa dibaca atau rusak.",
            )
        signer_key, signer_cert = issue_signer_certificate(
            ca_key, ca_cert, Identity(cn, org)
        )
        keys_dir.mkdir(parents=True, exist_ok=True)
        certs_dir.mkdir(parents=True, exist_ok=True)
        save_private_key(signer_key, signer_key_path, passphrase)
        save_certificate(signer_cert, signer_cert_path)
        return RedirectResponse("/setup?msg=signer_created", status_code=303)

    @app.get("/setup/download/signer-key")
    async def download_signer_key():
        return _download(signer_key_path, SIGNER_KEY_FILE)

    @app.get("/setup/download/signer-cert")
    async def download_signer_cert():
        return _download(signer_cert_path, SIGNER_CERT_FILE)

    @app.get("/setup/download/ca-cert")
    async def download_ca_cert():
        return _download(ca_cert_path, CA_FILE)

    # --- UC-02: penandatanganan dokumen -------------------------------------

    @app.get("/sign", response_class=HTMLResponse)
    async def sign_page(request: Request):
        return _render(request, "sign.html")

    @app.post("/sign", response_class=HTMLResponse)
    async def sign_submit(
        request: Request,
        document: UploadFile = File(...),
        key_file: UploadFile = File(...),
        passphrase: str = Form(""),
    ):
        doc_name = document.filename or ""
        try:
            if not doc_name or not key_file.filename:
                raise PortalError(
                    "Pilih dokumen dan file signer_key.pem terlebih dahulu."
                )
            doc_bytes = await _read_upload(document, "dokumen")
            key_bytes = await _read_upload(key_file, "private key")
            sig = sign_document_with_key_file(doc_bytes, key_bytes, passphrase or None)
        except PortalError as exc:
            return _render(
                request,
                "sign.html",
                status_code=exc.status_code,
                error=exc.message,
                document_name=doc_name,
            )
        except InvalidPassphraseError as exc:
            return _render(
                request,
                "sign.html",
                status_code=400,
                error=str(exc),
                document_name=doc_name,
            )
        sig_json = signature_to_json(sig)
        sig_name = _sig_filename(doc_name)
        sig_data_uri = (
            "data:application/json;base64,"
            + base64.b64encode(sig_json.encode("utf-8")).decode("ascii")
        )
        return _render(
            request,
            "sign.html",
            result=sig,
            sig_json=sig_json,
            sig_filename=sig_name,
            sig_data_uri=sig_data_uri,
            document_name=doc_name,
        )

    # --- UC-03 / UC-04 / UC-05: verifikasi dokumen --------------------------

    @app.get("/verify", response_class=HTMLResponse)
    async def verify_page(request: Request):
        return _render(request, "verify.html")

    @app.post("/verify", response_class=HTMLResponse)
    async def verify_submit(
        request: Request,
        document: UploadFile = File(...),
        signature_file: UploadFile = File(...),
        cert_file: UploadFile = File(...),
    ):
        doc_name = document.filename or ""
        try:
            if not doc_name or not signature_file.filename or not cert_file.filename:
                raise PortalError(
                    "Unggah dokumen, file .sig, dan sertifikat signer terlebih dahulu."
                )
            doc_bytes = await _read_upload(document, "dokumen")
            sig_bytes = await _read_upload(signature_file, "file .sig")
            cert_bytes = await _read_upload(cert_file, "sertifikat signer")
            if not ca_cert_path.is_file():
                raise PortalError(
                    "Root CA belum diinisialisasi. Buka halaman Setup untuk "
                    "membuat Root CA terlebih dahulu."
                )
            try:
                ca_cert = load_certificate(ca_cert_path)
            except (ValueError, OSError):
                raise PortalError(
                    "Sertifikat Root CA di server rusak atau tidak bisa dibaca."
                ) from None
            try:
                signer_cert = x509.load_pem_x509_certificate(cert_bytes)
            except ValueError:
                raise PortalError(
                    "File sertifikat signer bukan sertifikat X.509 PEM yang valid. "
                    "Periksa kembali file signer_cert.pem."
                ) from None
            result = verify_document(doc_bytes, sig_bytes, signer_cert, ca_cert)
        except MalformedSignatureError as exc:
            return _render(
                request,
                "verify.html",
                status_code=400,
                error=str(exc),
                document_name=doc_name,
            )
        except PortalError as exc:
            return _render(
                request,
                "verify.html",
                status_code=exc.status_code,
                error=exc.message,
                document_name=doc_name,
            )
        return _render(
            request,
            "verify.html",
            result=result,
            document_name=doc_name,
        )

    return app


app = create_app()
