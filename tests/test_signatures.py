"""Unit tests for crypto.signatures (RSA-PSS with SHA-256)."""

from __future__ import annotations

import pytest

from crypto.signatures import (
    KeyManagementError,
    ensure_rsa_keypair,
    generate_rsa_keypair,
    load_private_key,
    load_public_key,
    save_keypair,
    serialize_private_key,
    serialize_public_key,
    sign_data,
    verify_signature,
)


def test_generate_save_load_and_verify(tmp_path):
    priv_path = tmp_path / "issuer_priv.pem"
    pub_path = tmp_path / "issuer_pub.pem"
    save_keypair(priv_path, pub_path, key_size=2048)

    priv = load_private_key(priv_path)
    pub = load_public_key(pub_path)

    message = "a" * 64
    sig = sign_data(message, priv)
    assert isinstance(sig, bytes)
    assert len(sig) == 256
    assert verify_signature(message, sig, pub) is True
    assert verify_signature(message.encode("utf-8"), sig, pub) is True


def test_encrypted_private_key_roundtrip(tmp_path):
    priv_path = tmp_path / "enc_priv.pem"
    pub_path = tmp_path / "enc_pub.pem"
    password = "DevOnly-Test-Passphrase!"
    save_keypair(priv_path, pub_path, password=password)

    # Loading without password or wrong password must fail safely without leaking secret.
    with pytest.raises(KeyManagementError) as exc_info:
        load_private_key(priv_path, password="wrong-password")
    assert "wrong-password" not in str(exc_info.value)
    assert password not in str(exc_info.value)
    assert "BEGIN ENCRYPTED PRIVATE KEY" not in str(exc_info.value)

    loaded_priv = load_private_key(priv_path, password=password)
    loaded_pub = load_public_key(pub_path)
    sig = sign_data(b"merkle-root-sample", loaded_priv)
    assert verify_signature(b"merkle-root-sample", sig, loaded_pub) is True


def test_reject_modified_data_and_invalid_signature(rsa_keypair):
    priv, pub = rsa_keypair
    msg = "merkle-root-1234567890"
    sig = sign_data(msg, priv)

    assert verify_signature(msg + "!", sig, pub) is False
    tampered_sig = bytearray(sig)
    tampered_sig[0] ^= 0xFF
    assert verify_signature(msg, bytes(tampered_sig), pub) is False
    assert verify_signature(msg, b"", pub) is False
    assert verify_signature(msg, b"short", pub) is False
    assert verify_signature(msg, "not-bytes", pub) is False  # type: ignore[arg-type]


def test_reject_wrong_public_key(rsa_keypair):
    priv1, _ = rsa_keypair
    _, pub2 = generate_rsa_keypair(key_size=2048)
    sig = sign_data("root-digest", priv1)
    assert verify_signature("root-digest", sig, pub2) is False


def test_reject_malformed_keys_and_small_key_size(tmp_path):
    with pytest.raises(ValueError):
        generate_rsa_keypair(key_size=1024)

    bad_priv = tmp_path / "bad_priv.pem"
    bad_priv.write_bytes(b"NOT A VALID PRIVATE KEY MATERIAL")
    with pytest.raises(KeyManagementError) as exc_info:
        load_private_key(bad_priv)
    assert "NOT A VALID PRIVATE KEY MATERIAL" not in str(exc_info.value)

    with pytest.raises(KeyManagementError):
        load_public_key(b"NOT A VALID PUBLIC KEY")

    with pytest.raises(FileNotFoundError):
        load_private_key(tmp_path / "missing.pem")

    with pytest.raises(FileNotFoundError):
        load_public_key(tmp_path / "missing_pub.pem")


def test_ensure_rsa_keypair_does_not_overwrite_existing(tmp_path):
    priv_path = tmp_path / "k_priv.pem"
    pub_path = tmp_path / "k_pub.pem"
    ensure_rsa_keypair(priv_path, pub_path)
    original_priv = priv_path.read_bytes()
    original_pub = pub_path.read_bytes()

    # Second call must leave issuer keys untouched.
    ensure_rsa_keypair(priv_path, pub_path)
    assert priv_path.read_bytes() == original_priv
    assert pub_path.read_bytes() == original_pub

    # Missing public key should be re-derived from the existing private key.
    pub_path.unlink()
    ensure_rsa_keypair(priv_path, pub_path)
    assert priv_path.read_bytes() == original_priv
    assert pub_path.read_bytes() == original_pub


def test_save_keypair_refuses_silent_overwrite(tmp_path):
    priv_path = tmp_path / "p.pem"
    pub_path = tmp_path / "q.pem"
    save_keypair(priv_path, pub_path)
    with pytest.raises(FileExistsError):
        save_keypair(priv_path, pub_path)


def test_serialize_helpers_accept_pem_bytes(rsa_keypair):
    priv, pub = rsa_keypair
    priv_pem = serialize_private_key(priv)
    pub_pem = serialize_public_key(pub)
    loaded_priv = load_private_key(priv_pem)
    loaded_pub = load_public_key(pub_pem)
    sig = sign_data(b"hello", loaded_priv)
    assert verify_signature(b"hello", sig, loaded_pub) is True
