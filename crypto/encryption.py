"""AES-256-GCM authenticated storage encryption utilities for CertVault.

Payload format (binary BLOB stored in SQLite ``certificates.encrypted_data``):

    ``b"CVGCM1"`` (6 bytes) || ``nonce`` (12 bytes) || ``ciphertext + 16-byte tag``

The 6-byte magic header is also passed as Associated Authenticated Data (AAD)
(along with any caller-supplied ``associated_data``) so tampering with the
header, nonce, ciphertext, or authentication tag is rejected deterministically.

Legacy compatibility:
    The initial CertVault prototype encrypted certificate records with Fernet
    (``AES-128-CBC + HMAC-SHA256``), stored under ``storage.key`` with tokens
    starting with ``b"gAAAAA"``. This module never encrypts new data with
    Fernet and never relabels Fernet tokens as AES-256-GCM. It exposes an
    explicit ``decrypt_legacy_fernet`` helper strictly for safe migration and
    read-only compatibility with pre-existing database rows.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from pathlib import Path
from typing import Any, Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AESGCM_HEADER = b"CVGCM1"
AES_KEY_SIZE = 32  # 256-bit key
AES_NONCE_SIZE = 12  # 96-bit nonce recommended for GCM
AES_TAG_SIZE = 16  # 128-bit GCM authentication tag
MIN_PAYLOAD_SIZE = len(AESGCM_HEADER) + AES_NONCE_SIZE + AES_TAG_SIZE

BytesOrStr = Union[bytes, bytearray, memoryview, str]
PathLike = Union[str, os.PathLike[str]]


class EncryptionError(ValueError):
    """Raised when encryption inputs or key material are invalid."""


class DecryptionError(ValueError):
    """Raised when decryption fails due to tampering, wrong key, or bad payload."""


def _validate_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("AES key must be bytes-like.")
    key_bytes = bytes(key)
    if len(key_bytes) != AES_KEY_SIZE:
        raise EncryptionError(
            f"AES-256-GCM key must be exactly {AES_KEY_SIZE} bytes."
        )
    return key_bytes


def _build_aad(associated_data: Optional[bytes]) -> bytes:
    if associated_data is None:
        return AESGCM_HEADER
    if not isinstance(associated_data, (bytes, bytearray, memoryview)):
        raise TypeError("associated_data must be bytes-like or None.")
    return AESGCM_HEADER + bytes(associated_data)


def _to_bytes(plaintext: BytesOrStr) -> bytes:
    if isinstance(plaintext, bytes):
        return plaintext
    if isinstance(plaintext, (bytearray, memoryview)):
        return bytes(plaintext)
    if isinstance(plaintext, str):
        return plaintext.encode("utf-8")
    raise TypeError(
        f"Expected bytes, bytearray, memoryview, or str; got {type(plaintext).__name__}."
    )


def _restrict_file_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate_aes_key() -> bytes:
    """Generate a cryptographically secure 32-byte (256-bit) AES key."""
    return AESGCM.generate_key(bit_length=256)


def encode_key(key: bytes) -> str:
    """Encode a 32-byte AES key as a URL-safe base64 ASCII string."""
    validated = _validate_key(key)
    return base64.urlsafe_b64encode(validated).decode("ascii")


def decode_key(raw_key: Union[bytes, str]) -> bytes:
    """Decode a 32-byte AES key from raw bytes, 64-char hex, or base64 text.

    Error messages never include the key value.
    """
    if isinstance(raw_key, bytes) and len(raw_key) == AES_KEY_SIZE:
        return raw_key
    if isinstance(raw_key, (bytes, bytearray)):
        text = bytes(raw_key).decode("utf-8", errors="strict").strip()
    elif isinstance(raw_key, str):
        text = raw_key.strip()
    else:
        raise TypeError("raw_key must be bytes or str.")

    if not text:
        raise EncryptionError("AES key material is empty.")

    # Try 64-character hexadecimal string.
    if len(text) == AES_KEY_SIZE * 2:
        try:
            decoded = bytes.fromhex(text)
            if len(decoded) == AES_KEY_SIZE:
                return decoded
        except ValueError:
            pass

    # Try URL-safe or standard base64 string.
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            padded = text + ("=" * ((4 - len(text) % 4) % 4))
            decoded = decoder(padded.encode("ascii"))
            if len(decoded) == AES_KEY_SIZE:
                return decoded
        except (ValueError, binascii.Error, UnicodeEncodeError):
            continue

    raise EncryptionError(
        f"Invalid AES-256 key format; expected {AES_KEY_SIZE} raw bytes, "
        f"{AES_KEY_SIZE * 2} hex characters, or base64 encoding of {AES_KEY_SIZE} bytes."
    )


def load_aes_key(
    key_file: Optional[PathLike] = None,
    env_var: str = "CERTVAULT_AES_KEY",
) -> bytes:
    """Load the 32-byte AES-256 key from environment variable or key file.

    Precedence:
        1. ``os.environ[env_var]`` (if set and non-empty).
        2. ``key_file`` (if provided and exists).

    Raises:
        FileNotFoundError: If env var is unset and ``key_file`` does not exist.
        EncryptionError: If key material is empty or malformed.
    """
    env_value = os.environ.get(env_var, "").strip()
    if env_value:
        return decode_key(env_value)

    if key_file is None:
        raise EncryptionError(
            f"AES key not configured: set {env_var} or provide key_file."
        )
    path = Path(key_file)
    if not path.exists():
        raise FileNotFoundError(f"AES key file not found: {path}")
    if not path.is_file():
        raise EncryptionError(f"AES key path is not a regular file: {path}")
    return decode_key(path.read_bytes())


def save_aes_key(
    key_file: PathLike,
    key: Optional[bytes] = None,
    overwrite: bool = False,
) -> bytes:
    """Persist a 32-byte AES-256 key (URL-safe base64 encoded) to ``key_file``.

    Refuses to overwrite an existing key file unless ``overwrite=True``.
    """
    path = Path(key_file)
    if not overwrite and path.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing AES key file: {path}. Pass overwrite=True explicitly."
        )
    key_bytes = _validate_key(key) if key is not None else generate_aes_key()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(encode_key(key_bytes), encoding="ascii")
    _restrict_file_permissions(path)
    return key_bytes


def encrypt_data(
    plaintext: BytesOrStr,
    key: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Encrypt ``plaintext`` using AES-256-GCM with a fresh random 12-byte nonce.

    Returns:
        Binary payload formatted as ``CVGCM1 || nonce(12) || ciphertext+tag``.
    """
    key_bytes = _validate_key(key)
    data_bytes = _to_bytes(plaintext)
    nonce = os.urandom(AES_NONCE_SIZE)
    aad = _build_aad(associated_data)
    ciphertext_and_tag = AESGCM(key_bytes).encrypt(nonce, data_bytes, aad)
    return AESGCM_HEADER + nonce + ciphertext_and_tag


def decrypt_data(
    encrypted_payload: bytes,
    key: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Decrypt and authenticate an AES-256-GCM ``CVGCM1`` payload.

    Raises:
        DecryptionError: If the payload is malformed, wrong format, tampered,
            or decrypted with the wrong key / mismatched associated data.
    """
    key_bytes = _validate_key(key)
    if not isinstance(encrypted_payload, (bytes, bytearray, memoryview)):
        raise DecryptionError("Encrypted payload must be bytes-like.")
    payload = bytes(encrypted_payload)
    if len(payload) < MIN_PAYLOAD_SIZE:
        raise DecryptionError("Encrypted payload is truncated or invalid.")
    if not payload.startswith(AESGCM_HEADER):
        raise DecryptionError(
            "Unsupported or invalid payload header; expected AES-256-GCM (CVGCM1) format."
        )

    nonce_start = len(AESGCM_HEADER)
    nonce_end = nonce_start + AES_NONCE_SIZE
    nonce = payload[nonce_start:nonce_end]
    ciphertext_and_tag = payload[nonce_end:]
    aad = _build_aad(associated_data)

    try:
        return AESGCM(key_bytes).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag as exc:
        raise DecryptionError(
            "Decryption failed: authentication tag invalid (wrong key or tampered data)."
        ) from exc


def encrypt_json(
    data: Any,
    key: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Serialize ``data`` deterministically as UTF-8 JSON and encrypt with AES-256-GCM."""
    serialized = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return encrypt_data(serialized, key, associated_data=associated_data)


def decrypt_json(
    encrypted_payload: bytes,
    key: bytes,
    associated_data: Optional[bytes] = None,
) -> Any:
    """Decrypt an AES-256-GCM payload and parse the UTF-8 JSON object."""
    plaintext = decrypt_data(encrypted_payload, key, associated_data=associated_data)
    try:
        return json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("Decrypted payload is not valid UTF-8 JSON.") from exc


def is_aesgcm_payload(payload: bytes) -> bool:
    """Return ``True`` if ``payload`` has the ``CVGCM1`` header and minimum length."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(payload)
    return len(raw) >= MIN_PAYLOAD_SIZE and raw.startswith(AESGCM_HEADER)


def is_fernet_token(payload: bytes) -> bool:
    """Return ``True`` if ``payload`` looks like a legacy Fernet token."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(payload)
    # Standard Fernet tokens are base64url-encoded starting with version byte 0x80 -> "gAAAAA".
    return len(raw) >= 100 and raw.startswith(b"gAAAAA")


def decrypt_legacy_fernet(token: bytes, fernet_key: bytes) -> bytes:
    """Decrypt a legacy Fernet token for migration or read-only compatibility.

    This helper MUST NOT be used to encrypt new certificate records.
    """
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise DecryptionError("Legacy Fernet token must be bytes-like.")
    if not isinstance(fernet_key, (bytes, bytearray, memoryview)):
        raise TypeError("fernet_key must be bytes-like.")
    try:
        return Fernet(bytes(fernet_key)).decrypt(bytes(token))
    except (InvalidToken, ValueError) as exc:
        raise DecryptionError(
            "Legacy Fernet decryption failed (wrong key or tampered data)."
        ) from exc
