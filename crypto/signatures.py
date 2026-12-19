"""Reusable RSA-PSS (SHA-256) digital signature utilities for CertVault.

Configuration matches the existing CertVault issuer keypair and verification
contract:
    - Algorithm: RSA (minimum 2048-bit modulus, public exponent 65537)
    - Padding: PSS with MGF1(SHA-256) and maximum salt length
    - Hash: SHA-256
    - Key encoding: PKCS#8 PEM (private) and SubjectPublicKeyInfo PEM (public)

Note on team boundary:
    Eman owns the Merkle Tree and the workflow deciding *what* to sign (the
    hex Merkle root string). This module only provides reusable key loading,
    signing, and signature verification primitives.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

BytesOrStr = Union[bytes, bytearray, memoryview, str]
KeySource = Union[bytes, bytearray, str, os.PathLike[str]]
PasswordType = Optional[Union[bytes, str]]

DEFAULT_KEY_SIZE = 2048
MIN_KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537


class KeyManagementError(ValueError):
    """Raised when RSA key generation, loading, or serialization fails safely."""


def _pss_padding() -> padding.PSS:
    """Return the standardized CertVault RSA-PSS padding configuration."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _normalize_password(password: PasswordType) -> Optional[bytes]:
    if password is None:
        return None
    if isinstance(password, bytes):
        if len(password) == 0:
            raise ValueError("Password must not be empty; pass None for unencrypted PEM.")
        return password
    if isinstance(password, str):
        if len(password) == 0:
            raise ValueError("Password must not be empty; pass None for unencrypted PEM.")
        return password.encode("utf-8")
    raise TypeError("password must be bytes, str, or None.")


def _to_bytes(data: BytesOrStr) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(
        f"Expected bytes, bytearray, memoryview, or str; got {type(data).__name__}."
    )


def _read_pem_bytes(source: KeySource, label: str) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        pem = bytes(source)
        if not pem.strip():
            raise KeyManagementError(f"{label} PEM data is empty.")
        return pem
    if isinstance(source, (str, os.PathLike)):
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"{label} file not found: {path}")
        if not path.is_file():
            raise KeyManagementError(f"{label} path is not a regular file: {path}")
        pem = path.read_bytes()
        if not pem.strip():
            raise KeyManagementError(f"{label} file is empty: {path}")
        return pem
    raise TypeError(f"{label} source must be a file path or PEM bytes.")


def _restrict_file_permissions(path: Path) -> None:
    """Best-effort restriction of private key file permissions (POSIX mode 0600)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate_rsa_keypair(
    key_size: int = DEFAULT_KEY_SIZE,
    public_exponent: int = PUBLIC_EXPONENT,
) -> Tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate a new RSA keypair suitable for digital signing.

    Args:
        key_size: RSA modulus size in bits (minimum 2048).
        public_exponent: Standard RSA public exponent (default 65537).

    Returns:
        Tuple of ``(private_key, public_key)``.

    Raises:
        ValueError: If ``key_size`` is below 2048 or ``public_exponent`` is invalid.
    """
    if not isinstance(key_size, int) or isinstance(key_size, bool) or key_size < MIN_KEY_SIZE:
        raise ValueError(f"RSA key_size must be an integer >= {MIN_KEY_SIZE}.")
    if public_exponent not in (3, 65537) and (public_exponent < 3 or public_exponent % 2 == 0):
        raise ValueError("Invalid RSA public_exponent.")
    private_key = rsa.generate_private_key(
        public_exponent=public_exponent,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def serialize_private_key(
    private_key: RSAPrivateKey,
    password: PasswordType = None,
) -> bytes:
    """Serialize an RSA private key to PKCS#8 PEM format.

    If ``password`` is provided, the PEM output is encrypted with
    ``serialization.BestAvailableEncryption``.
    """
    if not isinstance(private_key, RSAPrivateKey):
        raise TypeError("private_key must be an RSAPrivateKey instance.")
    pw_bytes = _normalize_password(password)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(pw_bytes)
        if pw_bytes is not None
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def serialize_public_key(public_key: RSAPublicKey) -> bytes:
    """Serialize an RSA public key to SubjectPublicKeyInfo PEM format."""
    if not isinstance(public_key, RSAPublicKey):
        raise TypeError("public_key must be an RSAPublicKey instance.")
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def save_keypair(
    private_path: Union[str, os.PathLike[str]],
    public_path: Union[str, os.PathLike[str]],
    key_size: int = DEFAULT_KEY_SIZE,
    password: PasswordType = None,
    overwrite: bool = False,
) -> Tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate and persist an RSA keypair as PEM files.

    Refuses to overwrite existing key files unless ``overwrite=True``.
    """
    priv = Path(private_path)
    pub = Path(public_path)
    if not overwrite and (priv.exists() or pub.exists()):
        raise FileExistsError(
            "Refusing to overwrite existing RSA key file(s). Pass overwrite=True explicitly."
        )
    private_key, public_key = generate_rsa_keypair(key_size=key_size)
    priv.parent.mkdir(parents=True, exist_ok=True)
    pub.parent.mkdir(parents=True, exist_ok=True)

    priv.write_bytes(serialize_private_key(private_key, password=password))
    _restrict_file_permissions(priv)
    pub.write_bytes(serialize_public_key(public_key))
    return private_key, public_key


def load_private_key(
    source: KeySource,
    password: PasswordType = None,
) -> RSAPrivateKey:
    """Load an RSA private key from a PEM file path or raw PEM bytes.

    Errors never echo private key contents or passwords.
    """
    pem = _read_pem_bytes(source, "Private key")
    pw_bytes = _normalize_password(password)
    try:
        key = serialization.load_pem_private_key(pem, password=pw_bytes)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyManagementError(
            "Failed to load RSA private key: malformed PEM or incorrect password."
        ) from exc

    if not isinstance(key, RSAPrivateKey):
        raise KeyManagementError("Loaded private key is not an RSA private key.")
    if key.key_size < MIN_KEY_SIZE:
        raise KeyManagementError(
            f"Loaded RSA private key size ({key.key_size}) is below minimum {MIN_KEY_SIZE}."
        )
    return key


def load_public_key(source: KeySource) -> RSAPublicKey:
    """Load an RSA public key from a PEM file path or raw PEM bytes."""
    pem = _read_pem_bytes(source, "Public key")
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyManagementError(
            "Failed to load RSA public key: malformed PEM data."
        ) from exc

    if not isinstance(key, RSAPublicKey):
        raise KeyManagementError("Loaded public key is not an RSA public key.")
    if key.key_size < MIN_KEY_SIZE:
        raise KeyManagementError(
            f"Loaded RSA public key size ({key.key_size}) is below minimum {MIN_KEY_SIZE}."
        )
    return key


def ensure_rsa_keypair(
    private_path: Union[str, os.PathLike[str]],
    public_path: Union[str, os.PathLike[str]],
    key_size: int = DEFAULT_KEY_SIZE,
    password: PasswordType = None,
) -> None:
    """Ensure issuer RSA key files exist without regenerating an existing private key.

    - If neither file exists, generates a new keypair and writes both.
    - If ``private_path`` exists and ``public_path`` is missing, derives the public
      key from the existing private key instead of rotating the issuer identity.
    - If both exist, does nothing.
    """
    priv = Path(private_path)
    pub = Path(public_path)
    if priv.exists():
        if not pub.exists():
            private_key = load_private_key(priv, password=password)
            pub.parent.mkdir(parents=True, exist_ok=True)
            pub.write_bytes(serialize_public_key(private_key.public_key()))
        return

    if pub.exists():
        raise KeyManagementError(
            "Public key exists without a matching private key; refusing to overwrite."
        )
    save_keypair(priv, pub, key_size=key_size, password=password, overwrite=False)


def sign_data(data: BytesOrStr, private_key: RSAPrivateKey) -> bytes:
    """Sign ``data`` using RSA-PSS with SHA-256.

    Args:
        data: Byte-like message or UTF-8 string (e.g., hex Merkle root).
        private_key: Loaded ``RSAPrivateKey``.

    Returns:
        Raw RSA-PSS signature bytes (length equals modulus size in bytes, e.g. 256).
    """
    if not isinstance(private_key, RSAPrivateKey):
        raise TypeError("private_key must be an RSAPrivateKey instance.")
    message = _to_bytes(data)
    return private_key.sign(message, _pss_padding(), hashes.SHA256())


def verify_signature(
    data: BytesOrStr,
    signature: bytes,
    public_key: RSAPublicKey,
) -> bool:
    """Verify an RSA-PSS (SHA-256) signature over ``data`` using ``public_key``.

    Args:
        data: Original byte-like message or UTF-8 string.
        signature: Signature bytes to verify.
        public_key: Matching ``RSAPublicKey``.

    Returns:
        ``True`` if the signature is valid for ``data`` and ``public_key``;
        ``False`` for modified data, wrong key, empty/malformed/non-matching signature.

    Raises:
        TypeError: If ``data`` is not bytes-like/str or ``public_key`` is not an RSAPublicKey.
    """
    if not isinstance(public_key, RSAPublicKey):
        raise TypeError("public_key must be an RSAPublicKey instance.")
    message = _to_bytes(data)
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        return False
    sig_bytes = bytes(signature)
    if not sig_bytes:
        return False
    try:
        public_key.verify(sig_bytes, message, _pss_padding(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
