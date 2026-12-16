import base64
import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engine.errors import InvalidPassphraseError
from engine.hashing import sha256_hex

ALGORITHM = "Ed25519+SHA-256"


def sign_document(data: bytes, private_key: Ed25519PrivateKey) -> dict:
    """Buat detached signature (UC-02). Dokumen asli tidak diubah.

    Alurnya: dokumen -> hash SHA-256 -> hash itu ditandatangani private key.
    """
    digest_hex = sha256_hex(data)
    signature = private_key.sign(bytes.fromhex(digest_hex))
    return {
        "signature_base64": base64.b64encode(signature).decode("ascii"),
        "sha256_hash": digest_hex,
        "algorithm": ALGORITHM,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def sign_document_with_key_file(
    data: bytes, key_pem: bytes, passphrase: str | None
) -> dict:
    """Sama seperti sign_document, tapi kuncinya dibuka dulu dari isi PEM.

    Private key hanya hidup di memori, tidak pernah ditulis ulang ke disk.
    """
    from cryptography.hazmat.primitives import serialization

    try:
        key = serialization.load_pem_private_key(
            key_pem, password=passphrase.encode() if passphrase else None
        )
    except (ValueError, TypeError) as exc:
        raise InvalidPassphraseError(
            "Passphrase salah atau file private key tidak valid."
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise InvalidPassphraseError("Private key bukan Ed25519.")
    return sign_document(data, key)


def signature_to_json(signature: dict) -> str:
    """Isi file .sig yang disimpan/diunduh."""
    return json.dumps(signature, indent=2)
