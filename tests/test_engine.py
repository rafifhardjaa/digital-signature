import json
from datetime import datetime, timedelta, timezone

import pytest

from crypto_core import (
    Identity,
    create_root_ca,
    issue_signer_certificate,
    save_private_key,
)
from engine import (
    InvalidPassphraseError,
    MalformedSignatureError,
    VerificationStatus,
    sha256_hex,
    sign_document,
    sign_document_with_key_file,
    signature_to_json,
    verify_document,
)

DOC = b"Surat perjanjian kerja sama. Total: Rp 1.000.000"
PASSPHRASE = "rahasia-123"


@pytest.fixture(scope="module")
def pki():
    ca_key, ca_cert = create_root_ca(Identity("Root CA", "Cyber Sec"))
    signer_key, signer_cert = issue_signer_certificate(
        ca_key, ca_cert, Identity("Budi Signer", "Cyber Sec")
    )
    return ca_key, ca_cert, signer_key, signer_cert


@pytest.fixture
def signed(pki):
    _, ca_cert, signer_key, signer_cert = pki
    sig = signature_to_json(sign_document(DOC, signer_key))
    return sig, signer_cert, ca_cert


# UC-02: signing
def test_signature_file_has_required_fields(pki):
    sig = sign_document(DOC, pki[2])
    assert set(sig) == {"signature_base64", "sha256_hash", "algorithm", "timestamp"}
    assert sig["sha256_hash"] == sha256_hex(DOC)


def test_sign_with_encrypted_key_file(pki, tmp_path):
    key_path = tmp_path / "signer_key.pem"
    save_private_key(pki[2], key_path, PASSPHRASE)
    sig = sign_document_with_key_file(DOC, key_path.read_bytes(), PASSPHRASE)
    assert sig["sha256_hash"] == sha256_hex(DOC)


# UC-03: normal verification
def test_valid_document(signed):
    sig, signer_cert, ca_cert = signed
    result = verify_document(DOC, sig, signer_cert, ca_cert)
    assert result.status is VerificationStatus.VALID
    assert result.is_valid
    assert result.sha256_hash == sha256_hex(DOC)
    assert result.signer_common_name == "Budi Signer"
    assert result.signer_organization == "Cyber Sec"


# UC-04: tampering
def test_one_byte_change_is_tampered(signed):
    sig, signer_cert, ca_cert = signed
    result = verify_document(DOC + b".", sig, signer_cert, ca_cert)
    assert result.status is VerificationStatus.TAMPERED


def test_forged_hash_in_sig_is_invalid_signature(signed):
    sig, signer_cert, ca_cert = signed
    tampered_doc = DOC.replace(b"1.000.000", b"9.000.000")
    forged = json.loads(sig)
    forged["sha256_hash"] = sha256_hex(tampered_doc)  # hash dipalsukan agar cocok
    result = verify_document(tampered_doc, json.dumps(forged), signer_cert, ca_cert)
    assert result.status is VerificationStatus.INVALID_SIGNATURE


# UC-05: fake certificate
def test_rogue_self_signed_cert_is_untrusted(pki):
    _, ca_cert, _, _ = pki
    rogue_key, rogue_cert = create_root_ca(Identity("Budi Signer", "Cyber Sec"))
    sig = signature_to_json(sign_document(DOC, rogue_key))
    result = verify_document(DOC, sig, rogue_cert, ca_cert)
    assert result.status is VerificationStatus.UNTRUSTED_SIGNER


def test_cert_from_other_ca_is_untrusted(pki):
    _, ca_cert, _, _ = pki
    other_ca_key, other_ca_cert = create_root_ca(Identity("Root CA", "Cyber Sec"))
    rogue_key, rogue_cert = issue_signer_certificate(
        other_ca_key, other_ca_cert, Identity("Budi Signer", "Cyber Sec")
    )
    sig = signature_to_json(sign_document(DOC, rogue_key))
    result = verify_document(DOC, sig, rogue_cert, ca_cert)
    assert result.status is VerificationStatus.UNTRUSTED_SIGNER


def test_expired_cert_is_untrusted(signed):
    sig, signer_cert, ca_cert = signed
    future = datetime.now(timezone.utc) + timedelta(days=400)
    result = verify_document(DOC, sig, signer_cert, ca_cert, now=future)
    assert result.status is VerificationStatus.UNTRUSTED_SIGNER
    assert "kedaluwarsa" in result.reason


def test_wrong_key_for_valid_cert_is_invalid_signature(pki):
    _, ca_cert, _, signer_cert = pki
    other_key, _ = create_root_ca(Identity("X", "Y"))
    sig = signature_to_json(sign_document(DOC, other_key))
    result = verify_document(DOC, sig, signer_cert, ca_cert)
    assert result.status is VerificationStatus.INVALID_SIGNATURE


# UC-06: bad input
def test_wrong_passphrase_raises(pki, tmp_path):
    key_path = tmp_path / "signer_key.pem"
    save_private_key(pki[2], key_path, PASSPHRASE)
    with pytest.raises(InvalidPassphraseError):
        sign_document_with_key_file(DOC, key_path.read_bytes(), "salah")


def test_missing_passphrase_for_encrypted_key_raises(pki, tmp_path):
    key_path = tmp_path / "signer_key.pem"
    save_private_key(pki[2], key_path, PASSPHRASE)
    with pytest.raises(InvalidPassphraseError):
        sign_document_with_key_file(DOC, key_path.read_bytes(), None)


def test_garbage_key_file_raises():
    with pytest.raises(InvalidPassphraseError):
        sign_document_with_key_file(DOC, b"bukan pem", PASSPHRASE)


@pytest.mark.parametrize("cut", [10, 60, -5])
def test_truncated_sig_raises(signed, cut):
    sig, signer_cert, ca_cert = signed
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, sig[:cut], signer_cert, ca_cert)


def test_sig_missing_field_raises(signed):
    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    del broken["signature_base64"]
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)


def test_sig_bad_base64_raises(signed):
    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    broken["signature_base64"] = "!!!bukan-base64!!!"
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)


def test_binary_garbage_sig_raises(signed):
    _, signer_cert, ca_cert = signed
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, b"\xff\xfe\x00\x01", signer_cert, ca_cert)


def test_unsupported_algorithm_is_malformed(signed):
    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    broken["algorithm"] = "RSA-MD5"
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)


def test_invalid_timestamp_is_malformed(signed):
    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    broken["timestamp"] = "bukan-timestamp"
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)


@pytest.mark.parametrize("bad_hash", ["zz" * 32, "abc123", ""])
def test_invalid_hash_format_is_malformed(signed, bad_hash):
    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    broken["sha256_hash"] = bad_hash
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)


def test_signature_wrong_length_is_malformed(signed):
    import base64

    sig, signer_cert, ca_cert = signed
    broken = json.loads(sig)
    broken["signature_base64"] = base64.b64encode(b"pendek").decode("ascii")
    with pytest.raises(MalformedSignatureError):
        verify_document(DOC, json.dumps(broken), signer_cert, ca_cert)
