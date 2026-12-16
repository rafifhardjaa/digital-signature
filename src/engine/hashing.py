import hashlib


def sha256_hex(data: bytes) -> str:
    """Hash SHA-256 dari byte mentah dokumen, dalam bentuk heksadesimal."""
    return hashlib.sha256(data).hexdigest()
