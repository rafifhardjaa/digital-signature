import base64
import binascii
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import NameOID

from engine.errors import MalformedSignatureError
from engine.hashing import sha256_hex
from engine.signer import ALGORITHM

REQUIRED_FIELDS = ("signature_base64", "sha256_hash", "algorithm", "timestamp")
SIGNATURE_BYTES_LENGTH = 64
_HEX_CHARS = set("0123456789abcdefABCDEF")


class VerificationStatus(str, Enum):
    VALID = "VALID"
    TAMPERED = "TAMPERED"  # isi dokumen berubah setelah ditandatangani
    UNTRUSTED_SIGNER = "UNTRUSTED SIGNER"  # sertifikat bukan dari Root CA kita
    INVALID_SIGNATURE = "INVALID SIGNATURE"  # tanda tangan tidak cocok dengan kunci


@dataclass(frozen=True)
class ParsedSignature:
    signature_bytes: bytes
    sha256_hash: str
    algorithm: str
    timestamp: datetime


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    sha256_hash: str  # hash yang dihitung ulang dari dokumen yang diunggah
    signer_common_name: str | None
    signer_organization: str | None
    reason: str

    @property
    def is_valid(self) -> bool:
        return self.status is VerificationStatus.VALID


def parse_signature_file(raw: bytes | str) -> ParsedSignature:
    """Baca isi .sig. File rusak/terpotong -> MalformedSignatureError (UC-06)."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        sig = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedSignatureError("File .sig bukan JSON yang valid.") from exc
    if not isinstance(sig, dict):
        raise MalformedSignatureError("Isi file .sig tidak sesuai format.")
    missing = [
        f
        for f in REQUIRED_FIELDS
        if not isinstance(sig.get(f), str) or not sig[f].strip()
    ]
    if missing:
        raise MalformedSignatureError(f"Field .sig hilang: {', '.join(missing)}")

    if sig["algorithm"] != ALGORITHM:
        raise MalformedSignatureError(
            f"Algoritma tidak didukung: {sig['algorithm']}"
        )

    digest = sig["sha256_hash"].strip().lower()
    if len(digest) != 64 or any(c not in _HEX_CHARS for c in digest):
        raise MalformedSignatureError("Field sha256_hash bukan hash SHA-256 yang valid.")

    try:
        timestamp = datetime.fromisoformat(sig["timestamp"])
    except ValueError as exc:
        raise MalformedSignatureError("Field timestamp bukan ISO-8601 yang valid.") from exc
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    try:
        signature_bytes = base64.b64decode(sig["signature_base64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedSignatureError("signature_base64 rusak.") from exc
    if len(signature_bytes) != SIGNATURE_BYTES_LENGTH:
        raise MalformedSignatureError("Panjang tanda tangan Ed25519 tidak valid.")

    return ParsedSignature(
        signature_bytes=signature_bytes,
        sha256_hash=digest,
        algorithm=sig["algorithm"],
        timestamp=timestamp,
    )


def _attr(cert: x509.Certificate, oid) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else None


def check_chain(
    signer_cert: x509.Certificate,
    ca_cert: x509.Certificate,
    now: datetime | None = None,
) -> str | None:
    """Cek sertifikat signer sah dari Root CA. Return None kalau sah,
    atau alasan penolakan (string) kalau tidak."""
    now = now or datetime.now(timezone.utc)

    try:
        is_ca = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    if not is_ca:
        return "Sertifikat CA tidak punya hak menerbitkan sertifikat."

    if signer_cert.issuer != ca_cert.subject:
        return "Sertifikat signer tidak diterbitkan oleh Root CA sistem."
    try:
        signer_cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError, TypeError):
        return "Tanda tangan pada sertifikat signer tidak cocok dengan Root CA."

    for label, cert in (("signer", signer_cert), ("Root CA", ca_cert)):
        if now < cert.not_valid_before_utc:
            return f"Sertifikat {label} belum berlaku."
        if now > cert.not_valid_after_utc:
            return f"Sertifikat {label} sudah kedaluwarsa."
    return None


def verify_document(
    data: bytes,
    signature_file: bytes | str,
    signer_cert: x509.Certificate,
    ca_cert: x509.Certificate,
    now: datetime | None = None,
) -> VerificationResult:
    """Verifikasi dokumen (UC-03, UC-04, UC-05).

    Urutan cek: 1) rantai sertifikat  2) hash dokumen  3) tanda tangan.
    """
    sig = parse_signature_file(signature_file)  # bisa raise MalformedSignatureError
    actual_hash = sha256_hex(data)
    cn = _attr(signer_cert, NameOID.COMMON_NAME)
    org = _attr(signer_cert, NameOID.ORGANIZATION_NAME)

    def result(status: VerificationStatus, reason: str) -> VerificationResult:
        return VerificationResult(status, actual_hash, cn, org, reason)

    problem = check_chain(signer_cert, ca_cert, now)
    if problem:
        return result(VerificationStatus.UNTRUSTED_SIGNER, problem)

    if actual_hash != sig.sha256_hash:
        return result(
            VerificationStatus.TAMPERED,
            "Hash dokumen berbeda dari saat ditandatangani; isi sudah diubah.",
        )

    public_key = signer_cert.public_key()
    if not isinstance(public_key, Ed25519PublicKey):
        return result(
            VerificationStatus.UNTRUSTED_SIGNER, "Sertifikat signer bukan Ed25519."
        )
    try:
        public_key.verify(sig.signature_bytes, bytes.fromhex(actual_hash))
    except (InvalidSignature, ValueError):
        return result(
            VerificationStatus.INVALID_SIGNATURE,
            "Tanda tangan tidak cocok dengan kunci publik pada sertifikat.",
        )
    return result(VerificationStatus.VALID, "Dokumen asli dan tanda tangan sah.")
