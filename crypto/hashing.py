"""Reusable SHA-256 hashing utilities for CertVault.

All text inputs are encoded strictly as UTF-8. Digest comparisons use
``hmac.compare_digest`` to prevent timing side-channel leaks.

Note on team boundary:
    This module provides general-purpose SHA-256 primitives. It does NOT
    alter Eman's Merkle Tree leaf/node serialization format.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Union

BytesOrStr = Union[bytes, bytearray, memoryview, str]
PathLike = Union[str, os.PathLike[str]]

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_CHUNK_SIZE = 65536


def _to_bytes(data: BytesOrStr) -> bytes:
    """Convert supported byte-like or string input to ``bytes`` using UTF-8."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(
        f"Expected bytes, bytearray, memoryview, or str; got {type(data).__name__}."
    )


def sha256_hash(data: BytesOrStr) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of ``data``.

    Args:
        data: Byte-like data or UTF-8 string to hash.

    Returns:
        A 64-character lowercase hexadecimal SHA-256 digest.

    Raises:
        TypeError: If ``data`` is not bytes-like or ``str``.
    """
    return hashlib.sha256(_to_bytes(data)).hexdigest()


def sha256_file(file_path: PathLike, chunk_size: int = _DEFAULT_CHUNK_SIZE) -> str:
    """Compute the SHA-256 digest of a file using streaming reads.

    Args:
        file_path: Path to an existing regular file.
        chunk_size: Positive number of bytes to read per chunk.

    Returns:
        A 64-character lowercase hexadecimal SHA-256 digest.

    Raises:
        TypeError: If ``file_path`` is not a path-like string or ``chunk_size`` is invalid.
        ValueError: If ``chunk_size`` is not positive or path points to a directory.
        FileNotFoundError: If the file does not exist.
    """
    if not isinstance(file_path, (str, os.PathLike)):
        raise TypeError("file_path must be a string or PathLike object.")
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a regular file: {path}")

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json_bytes(data: Any) -> bytes:
    """Deterministically serialize JSON-compatible structured data to UTF-8 bytes.

    Keys are sorted recursively and extraneous whitespace is removed so identical
    structures always produce identical byte sequences across platforms.

    Args:
        data: JSON-serializable object (e.g., dict of certificate fields).

    Returns:
        Canonical UTF-8 JSON bytes.

    Raises:
        TypeError: If ``data`` contains non-JSON-serializable values.
        ValueError: If ``data`` contains NaN/Infinity values.
    """
    serialized = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return serialized.encode("utf-8")


def sha256_json(data: Any) -> str:
    """Compute the SHA-256 digest of canonically serialized JSON data."""
    return sha256_hash(canonical_json_bytes(data))


def verify_hash(data: BytesOrStr, expected_digest: str) -> bool:
    """Verify ``data`` against an expected SHA-256 hex digest in constant time.

    Args:
        data: Byte-like data or UTF-8 string to hash and verify.
        expected_digest: Expected 64-character hex SHA-256 digest (case-insensitive).

    Returns:
        ``True`` if digests match; ``False`` if they differ or if ``expected_digest``
        is empty/malformed.

    Raises:
        TypeError: If ``data`` is not bytes-like/str or ``expected_digest`` is not str.
    """
    if not isinstance(expected_digest, str):
        raise TypeError(
            f"expected_digest must be a str; got {type(expected_digest).__name__}."
        )
    normalized = expected_digest.strip().lower()
    if not _SHA256_HEX_RE.match(normalized):
        return False
    actual = sha256_hash(data)
    return hmac.compare_digest(actual, normalized)


def verify_file_hash(file_path: PathLike, expected_digest: str) -> bool:
    """Verify a file's SHA-256 digest against ``expected_digest`` in constant time."""
    if not isinstance(expected_digest, str):
        raise TypeError(
            f"expected_digest must be a str; got {type(expected_digest).__name__}."
        )
    normalized = expected_digest.strip().lower()
    if not _SHA256_HEX_RE.match(normalized):
        return False
    actual = sha256_file(file_path)
    return hmac.compare_digest(actual, normalized)
