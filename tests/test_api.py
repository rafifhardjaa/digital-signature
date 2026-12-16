import base64
import json
import re

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from api.main import create_app
from crypto_core import Identity, create_root_ca, issue_signer_certificate
from engine import sha256_hex, sign_document, signature_to_json

CA_IDENTITY = Identity("Cyber Sec Root CA", "Cyber Sec")
SIGNER_IDENTITY = Identity("Budi Signer", "Cyber Sec")
PASSPHRASE = "rahasia-123"
DOC = b"Surat perjanjian kerja sama. Total: Rp 1.000.000"

DATA_URI_RE = re.compile(r"data:application/json;base64,([A-Za-z0-9+/=]+)")


@pytest.fixture
def client(tmp_path):
    app = create_app(keys_dir=tmp_path / "keys", certs_dir=tmp_path / "certs")
    with TestClient(app) as test_client:
        yield test_client


def setup_ca(client: TestClient) -> None:
    resp = client.post(
        "/setup/ca",
        data={
            "common_name": CA_IDENTITY.common_name,
            "organization": CA_IDENTITY.organization,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303


def setup_signer(client: TestClient, passphrase: str = PASSPHRASE) -> None:
    resp = client.post(
        "/setup/signer",
        data={
            "common_name": SIGNER_IDENTITY.common_name,
            "organization": SIGNER_IDENTITY.organization,
            "passphrase": passphrase,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303


def download_signer_files(client: TestClient) -> tuple[bytes, bytes]:
    key_pem = client.get("/setup/download/signer-key")
    cert_pem = client.get("/setup/download/signer-cert")
    assert key_pem.status_code == 200
    assert cert_pem.status_code == 200
    return key_pem.content, cert_pem.content


def sign_via_api(
    client: TestClient,
    document: bytes = DOC,
    passphrase: str = PASSPHRASE,
) -> tuple[str, bytes]:
    """Kirim form /sign dan ambil isi .sig dari link unduhan di halaman hasil."""
    key_pem, cert_pem = download_signer_files(client)
    resp = client.post(
        "/sign",
        files={
            "document": ("kontrak.txt", document, "text/plain"),
            "key_file": ("signer_key.pem", key_pem, "application/x-pem-file"),
        },
        data={"passphrase": passphrase},
    )
    assert resp.status_code == 200
    match = DATA_URI_RE.search(resp.text)
    assert match, "Link unduhan .sig tidak ditemukan di halaman hasil"
    sig_json = base64.b64decode(match.group(1)).decode("utf-8")
    return sig_json, cert_pem


def verify_via_api(
    client: TestClient,
    document: bytes,
    sig_json: str,
    cert_pem: bytes,
    sig_name: str = "kontrak.txt.sig",
):
    return client.post(
        "/verify",
        files={
            "document": ("kontrak.txt", document, "text/plain"),
            "signature_file": (sig_name, sig_json.encode("utf-8"), "application/json"),
            "cert_file": ("signer_cert.pem", cert_pem, "application/x-pem-file"),
        },
    )


# --- Portal & static --------------------------------------------------------


def test_index_and_static_available(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Root CA" in resp.text
    assert "Belum Ada" in resp.text

    css = client.get("/static/style.css")
    assert css.status_code == 200


# --- UC-01: CA & signer -----------------------------------------------------


def test_setup_ca_and_signer_with_downloads(client):
    setup_ca(client)
    setup_signer(client)

    key_pem, cert_pem = download_signer_files(client)
    assert b"ENCRYPTED PRIVATE KEY" in key_pem
    assert PASSPHRASE.encode() not in key_pem
    assert b"BEGIN CERTIFICATE" in cert_pem

    page = client.get("/setup")
    assert page.status_code == 200
    assert "Sudah Ada" in page.text
    ca_download = client.get("/setup/download/ca-cert")
    assert ca_download.status_code == 200
    assert b"BEGIN CERTIFICATE" in ca_download.content


def test_setup_ca_does_not_overwrite_existing(client, tmp_path):
    setup_ca(client)
    ca_key_path = tmp_path / "keys" / "ca_key.pem"
    original_key = ca_key_path.read_bytes()

    resp = client.post(
        "/setup/ca",
        data={"common_name": "Other CA", "organization": "Other"},
    )
    assert resp.status_code == 409
    assert "sudah ada" in resp.text
    assert ca_key_path.read_bytes() == original_key


def test_signer_requires_ca(client):
    resp = client.post(
        "/setup/signer",
        data={
            "common_name": "Budi Signer",
            "organization": "Cyber Sec",
            "passphrase": PASSPHRASE,
        },
    )
    assert resp.status_code == 400
    assert "Root CA belum diinisialisasi" in resp.text


def test_signer_rejects_short_passphrase(client):
    setup_ca(client)
    resp = client.post(
        "/setup/signer",
        data={
            "common_name": "Budi Signer",
            "organization": "Cyber Sec",
            "passphrase": "123",
        },
    )
    assert resp.status_code == 400
    assert "minimal 8 karakter" in resp.text


def test_download_without_setup_returns_404(client):
    resp = client.get("/setup/download/signer-key")
    assert resp.status_code == 404


def test_setup_form_missing_fields_returns_422(client):
    resp = client.post("/setup/signer", data={})
    assert resp.status_code == 422
    assert "Input form tidak lengkap" in resp.text


# --- UC-02: signing ---------------------------------------------------------


def test_sign_returns_sig_fields_and_download(client):
    setup_ca(client)
    setup_signer(client)
    key_pem, _ = download_signer_files(client)

    resp = client.post(
        "/sign",
        files={
            "document": ("laporan.pdf", DOC, "application/pdf"),
            "key_file": ("signer_key.pem", key_pem, "application/x-pem-file"),
        },
        data={"passphrase": PASSPHRASE},
    )
    assert resp.status_code == 200
    assert sha256_hex(DOC) in resp.text
    assert 'download="laporan.pdf.sig"' in resp.text

    match = DATA_URI_RE.search(resp.text)
    assert match
    sig = json.loads(base64.b64decode(match.group(1)).decode("utf-8"))
    assert set(sig) == {"signature_base64", "sha256_hash", "algorithm", "timestamp"}
    assert sig["sha256_hash"] == sha256_hex(DOC)
    assert sig["algorithm"] == "Ed25519+SHA-256"


def test_sign_wrong_passphrase_returns_400(client):
    setup_ca(client)
    setup_signer(client)
    key_pem, _ = download_signer_files(client)

    resp = client.post(
        "/sign",
        files={
            "document": ("kontrak.txt", DOC, "text/plain"),
            "key_file": ("signer_key.pem", key_pem, "application/x-pem-file"),
        },
        data={"passphrase": "salah-passphrase"},
    )
    assert resp.status_code == 400
    assert "Passphrase salah" in resp.text


def test_sign_garbage_key_file_returns_400(client):
    resp = client.post(
        "/sign",
        files={
            "document": ("kontrak.txt", DOC, "text/plain"),
            "key_file": ("signer_key.pem", b"bukan pem", "application/x-pem-file"),
        },
        data={"passphrase": PASSPHRASE},
    )
    assert resp.status_code == 400
    assert "Passphrase salah" in resp.text


def test_sign_missing_fields_returns_422(client):
    resp = client.post("/sign", data={"passphrase": PASSPHRASE})
    assert resp.status_code == 422
    assert "Input form tidak lengkap" in resp.text


def test_upload_over_limit_returns_413(tmp_path):
    app = create_app(
        keys_dir=tmp_path / "keys",
        certs_dir=tmp_path / "certs",
        max_upload_bytes=32,
    )
    with TestClient(app) as small_client:
        resp = small_client.post(
            "/sign",
            files={
                "document": ("besar.bin", b"x" * 100, "application/octet-stream"),
                "key_file": ("signer_key.pem", b"x", "application/x-pem-file"),
            },
            data={"passphrase": PASSPHRASE},
        )
    assert resp.status_code == 413
    assert "melebihi batas" in resp.text


# --- UC-03 / UC-04 / UC-05: verification ------------------------------------


def test_verify_valid_document(client):
    setup_ca(client)
    setup_signer(client)
    sig_json, cert_pem = sign_via_api(client)

    resp = verify_via_api(client, DOC, sig_json, cert_pem)
    assert resp.status_code == 200
    assert "VALID" in resp.text
    assert "badge-valid" in resp.text
    assert sha256_hex(DOC) in resp.text
    assert "Budi Signer" in resp.text
    assert "Cyber Sec" in resp.text


def test_verify_tampered_document(client):
    setup_ca(client)
    setup_signer(client)
    sig_json, cert_pem = sign_via_api(client)

    resp = verify_via_api(client, DOC + b".", sig_json, cert_pem)
    assert resp.status_code == 200
    assert "TAMPERED" in resp.text
    assert "badge-invalid" in resp.text


def test_verify_forged_hash_is_invalid_signature(client):
    setup_ca(client)
    setup_signer(client)
    sig_json, cert_pem = sign_via_api(client)

    tampered_doc = DOC.replace(b"1.000.000", b"9.000.000")
    forged = json.loads(sig_json)
    forged["sha256_hash"] = sha256_hex(tampered_doc)

    resp = verify_via_api(client, tampered_doc, json.dumps(forged), cert_pem)
    assert resp.status_code == 200
    assert "INVALID SIGNATURE" in resp.text
    assert "badge-invalid" in resp.text


def test_verify_untrusted_signer_from_other_ca(client):
    setup_ca(client)
    other_ca_key, other_ca_cert = create_root_ca(CA_IDENTITY)
    rogue_key, rogue_cert = issue_signer_certificate(
        other_ca_key, other_ca_cert, SIGNER_IDENTITY
    )
    sig_json = signature_to_json(sign_document(DOC, rogue_key))
    rogue_cert_pem = rogue_cert.public_bytes(serialization.Encoding.PEM)

    resp = verify_via_api(client, DOC, sig_json, rogue_cert_pem)
    assert resp.status_code == 200
    assert "UNTRUSTED SIGNER" in resp.text
    assert "badge-invalid" in resp.text


def test_verify_self_signed_rogue_cert_is_untrusted(client):
    setup_ca(client)
    rogue_key, rogue_cert = create_root_ca(SIGNER_IDENTITY)
    sig_json = signature_to_json(sign_document(DOC, rogue_key))
    rogue_cert_pem = rogue_cert.public_bytes(serialization.Encoding.PEM)

    resp = verify_via_api(client, DOC, sig_json, rogue_cert_pem)
    assert resp.status_code == 200
    assert "UNTRUSTED SIGNER" in resp.text


def test_verify_without_ca_returns_400(client):
    resp = verify_via_api(
        client,
        DOC,
        json.dumps({"dummy": "x"}),
        b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
    )
    assert resp.status_code == 400
    assert "Root CA belum diinisialisasi" in resp.text


# --- UC-06: broken input ----------------------------------------------------


def test_verify_truncated_sig_returns_400(client):
    setup_ca(client)
    setup_signer(client)
    sig_json, cert_pem = sign_via_api(client)

    resp = verify_via_api(client, DOC, sig_json[:40], cert_pem)
    assert resp.status_code == 400
    assert "bukan JSON yang valid" in resp.text


def test_verify_garbage_cert_returns_400(client):
    setup_ca(client)
    setup_signer(client)
    sig_json, _ = sign_via_api(client)

    resp = verify_via_api(client, DOC, sig_json, b"bukan sertifikat")
    assert resp.status_code == 400
    assert "bukan sertifikat X.509 PEM yang valid" in resp.text


def test_verify_missing_fields_returns_422(client):
    resp = client.post("/verify", files={"document": ("doc.txt", DOC, "text/plain")})
    assert resp.status_code == 422
    assert "Input form tidak lengkap" in resp.text
