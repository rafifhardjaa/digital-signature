class EngineError(Exception):
    """Base class for all engine errors."""


class InvalidPassphraseError(EngineError):
    """Passphrase salah, atau file private key tidak bisa dibuka (UC-06)."""


class MalformedSignatureError(EngineError):
    """File .sig rusak, terpotong, atau isinya tidak lengkap (UC-06)."""
