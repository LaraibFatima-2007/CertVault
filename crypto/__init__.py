"""CertVault reusable cryptography and QR package (Laraib's assigned scope).

Submodules:
    - ``crypto.hashing``: SHA-256 hashing and constant-time verification.
    - ``crypto.signatures``: RSA-PSS (SHA-256) key management, signing, and verification.
    - ``crypto.encryption``: AES-256-GCM authenticated storage encryption (+ legacy Fernet read helper).
    - ``crypto.qr``: Verification QR code generation for ``/verify/<token>``.
"""

from .encryption import (
    AESGCM_HEADER,
    AES_KEY_SIZE,
    AES_NONCE_SIZE,
    DecryptionError,
    EncryptionError,
    decrypt_data,
    decrypt_json,
    decrypt_legacy_fernet,
    encrypt_data,
    encrypt_json,
    generate_aes_key,
    is_aesgcm_payload,
    is_fernet_token,
    load_aes_key,
    save_aes_key,
)
from .hashing import (
    canonical_json_bytes,
    sha256_file,
    sha256_hash,
    sha256_json,
    verify_file_hash,
    verify_hash,
)
from .qr import (
    QRGenerationError,
    build_verification_url,
    generate_qr_base64,
    generate_qr_data_uri,
    generate_qr_png,
    generate_verification_qr_data_uri,
    generate_verification_qr_png,
)
from .signatures import (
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

__all__ = [
    # Hashing
    "sha256_hash",
    "sha256_file",
    "canonical_json_bytes",
    "sha256_json",
    "verify_hash",
    "verify_file_hash",
    # RSA signatures
    "KeyManagementError",
    "generate_rsa_keypair",
    "serialize_private_key",
    "serialize_public_key",
    "save_keypair",
    "load_private_key",
    "load_public_key",
    "ensure_rsa_keypair",
    "sign_data",
    "verify_signature",
    # AES-256-GCM encryption
    "AESGCM_HEADER",
    "AES_KEY_SIZE",
    "AES_NONCE_SIZE",
    "EncryptionError",
    "DecryptionError",
    "generate_aes_key",
    "load_aes_key",
    "save_aes_key",
    "encrypt_data",
    "decrypt_data",
    "encrypt_json",
    "decrypt_json",
    "is_aesgcm_payload",
    "is_fernet_token",
    "decrypt_legacy_fernet",
    # QR generation
    "QRGenerationError",
    "build_verification_url",
    "generate_qr_png",
    "generate_qr_base64",
    "generate_qr_data_uri",
    "generate_verification_qr_png",
    "generate_verification_qr_data_uri",
]
