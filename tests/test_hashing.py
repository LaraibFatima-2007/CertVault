"""Unit tests for crypto.hashing (SHA-256 utilities)."""

from __future__ import annotations

import hashlib

import pytest

from crypto.hashing import (
    canonical_json_bytes,
    sha256_file,
    sha256_hash,
    sha256_json,
    verify_file_hash,
    verify_hash,
)


def test_sha256_known_vector_bytes_and_str():
    expected = hashlib.sha256(b"hello certvault").hexdigest()
    assert sha256_hash(b"hello certvault") == expected
    assert sha256_hash("hello certvault") == expected
    assert sha256_hash(bytearray(b"hello certvault")) == expected
    assert sha256_hash(memoryview(b"hello certvault")) == expected
    assert len(expected) == 64


def test_sha256_empty_and_utf8():
    assert sha256_hash(b"") == hashlib.sha256(b"").hexdigest()
    assert sha256_hash("") == hashlib.sha256(b"").hexdigest()
    text = "CertVault — NUST 🎓"
    assert sha256_hash(text) == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_sha256_deterministic_and_sensitive_to_change():
    d1 = sha256_hash("CV-12345678|CS|3.85")
    d2 = sha256_hash("CV-12345678|CS|3.85")
    d3 = sha256_hash("CV-12345678|CS|3.86")
    assert d1 == d2
    assert d1 != d3


def test_verify_hash_valid_case_insensitive_and_invalid():
    digest = sha256_hash("integrity check")
    assert verify_hash("integrity check", digest) is True
    assert verify_hash("integrity check", digest.upper()) is True
    assert verify_hash("integrity check", f"  {digest}  ") is True
    assert verify_hash("tampered check", digest) is False
    assert verify_hash("integrity check", "0" * 64) is False
    assert verify_hash("integrity check", "") is False
    assert verify_hash("integrity check", "not-a-valid-hex-digest") is False


def test_invalid_inputs_raise_type_error():
    with pytest.raises(TypeError):
        sha256_hash(12345)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        sha256_hash(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_hash("abc", 123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_hash(None, "0" * 64)  # type: ignore[arg-type]


def test_canonical_json_is_order_independent():
    a = {"b": 2, "a": {"y": 1, "x": 0}}
    b = {"a": {"x": 0, "y": 1}, "b": 2}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert sha256_json(a) == sha256_json(b)


def test_sha256_file_and_verify_file_hash(tmp_path):
    sample = tmp_path / "cert_blob.bin"
    content = b"CertVault file hashing test " * 5000
    sample.write_bytes(content)
    expected = hashlib.sha256(content).hexdigest()
    assert sha256_file(sample, chunk_size=1024) == expected
    assert verify_file_hash(sample, expected) is True
    assert verify_file_hash(sample, "f" * 64) is False


def test_sha256_file_error_handling(tmp_path):
    missing = tmp_path / "does_not_exist.bin"
    with pytest.raises(FileNotFoundError):
        sha256_file(missing)
    with pytest.raises(ValueError):
        sha256_file(tmp_path)
    sample = tmp_path / "f.bin"
    sample.write_bytes(b"ok")
    with pytest.raises(ValueError):
        sha256_file(sample, chunk_size=0)
