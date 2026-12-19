"""Unit tests for crypto.encryption (AES-256-GCM storage encryption)."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from crypto.encryption import (
    AESGCM_HEADER,
    AES_KEY_SIZE,
    AES_NONCE_SIZE,
    DecryptionError,
    EncryptionError,
    decode_key,
    decrypt_data,
    decrypt_json,
    decrypt_legacy_fernet,
    encode_key,
    encrypt_data,
    encrypt_json,
    generate_aes_key,
    is_aesgcm_payload,
    is_fernet_token,
    load_aes_key,
    save_aes_key,
)


def test_encrypt_decrypt_roundtrip_bytes_and_json(aes_key):
    plaintext = b"Sensitive certificate payload"
    payload = encrypt_data(plaintext, aes_key)
    assert is_aesgcm_payload(payload) is True
    assert payload.startswith(AESGCM_HEADER)
    assert decrypt_data(payload, aes_key) == plaintext

    cert_dict = {
        "student_name": "Ayesha Khan",
        "student_id": "2024-CS-101",
        "degree": "BS Computer Science",
        "cgpa": "3.88",
        "expiry_date": "2028-12-31",
    }
    enc_json = encrypt_json(cert_dict, aes_key)
    assert decrypt_json(enc_json, aes_key) == cert_dict


def test_fresh_nonce_on_every_encryption(aes_key):
    msg = b"Identical certificate payload"
    p1 = encrypt_data(msg, aes_key)
    p2 = encrypt_data(msg, aes_key)
    assert p1 != p2
    nonce_start = len(AESGCM_HEADER)
    nonce_end = nonce_start + AES_NONCE_SIZE
    assert p1[nonce_start:nonce_end] != p2[nonce_start:nonce_end]


def test_reject_tampered_header_nonce_ciphertext_or_tag(aes_key):
    payload = encrypt_data(b"do not tamper", aes_key)
    for idx in (0, len(AESGCM_HEADER), len(payload) // 2, len(payload) - 1):
        mutated = bytearray(payload)
        mutated[idx] ^= 0x01
        with pytest.raises(DecryptionError):
            decrypt_data(bytes(mutated), aes_key)


def test_reject_wrong_key_and_mismatched_aad(aes_key):
    other_key = generate_aes_key()
    payload = encrypt_data(b"classified", aes_key, associated_data=b"CV-11112222")
    with pytest.raises(DecryptionError):
        decrypt_data(payload, other_key, associated_data=b"CV-11112222")
    with pytest.raises(DecryptionError):
        decrypt_data(payload, aes_key, associated_data=b"CV-99999999")
    assert decrypt_data(payload, aes_key, associated_data=b"CV-11112222") == b"classified"


def test_reject_invalid_keys_and_payloads(aes_key):
    with pytest.raises(EncryptionError):
        encrypt_data(b"abc", b"short-key")
    with pytest.raises(EncryptionError):
        decode_key("not-a-valid-32-byte-key")
    with pytest.raises(DecryptionError):
        decrypt_data(b"CVGCM1" + b"\x00" * 5, aes_key)
    with pytest.raises(DecryptionError):
        decrypt_data(b"NOT_GCM" + b"\x00" * 50, aes_key)
    with pytest.raises(DecryptionError):
        decrypt_data("not-bytes", aes_key)  # type: ignore[arg-type]


def test_key_encoding_env_and_file_loading(tmp_path, monkeypatch):
    key = generate_aes_key()
    assert len(key) == AES_KEY_SIZE
    assert decode_key(encode_key(key)) == key
    assert decode_key(key.hex()) == key

    key_file = tmp_path / "dev_aes.key"
    save_aes_key(key_file, key=key)
    with pytest.raises(FileExistsError):
        save_aes_key(key_file, key=key)

    monkeypatch.delenv("CERTVAULT_AES_KEY", raising=False)
    assert load_aes_key(key_file=key_file) == key

    env_key = generate_aes_key()
    monkeypatch.setenv("CERTVAULT_AES_KEY", encode_key(env_key))
    assert load_aes_key(key_file=key_file) == env_key


def test_legacy_fernet_detection_and_no_silent_relabel(aes_key):
    fkey = Fernet.generate_key()
    token = Fernet(fkey).encrypt(b'{"student_name":"Legacy"}')
    assert is_fernet_token(token) is True
    assert is_aesgcm_payload(token) is False

    # Passing a Fernet token to AES-256-GCM decryptor MUST fail.
    with pytest.raises(DecryptionError):
        decrypt_data(token, aes_key)

    # Explicit legacy helper decrypts it accurately.
    assert decrypt_legacy_fernet(token, fkey) == b'{"student_name":"Legacy"}'
