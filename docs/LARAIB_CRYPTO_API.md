# CertVault — Laraib's Cryptography & QR Layer API Reference

**Owner:** Laraib Fatima
**Scope:** Reusable SHA-256 hashing, RSA-PSS (SHA-256) digital signatures, AES-256-GCM authenticated storage encryption, and QR code verification integration.
**Reference Architecture:** `CertVault_Security_Architecture_Lab_Report_Group2.docx`

---

## 1. Architecture vs. Existing Codebase Alignment

During inspection of Eman's uploaded ZIP (`CertVault_.zip`) alongside the architecture report, the following differences were identified and handled conservatively without rewriting Eman's or Farhad's assigned components:

| Area | Architecture Report | Existing Implementation (`app.py`) | Integration Decision |
|---|---|---|---|
| **Encryption at rest** | Recommends AES authenticated encryption (AES-256-GCM) | Used Fernet (`AES-128-CBC + HMAC-SHA256`) with `storage.key`; 1 existing certificate (`CV-7F375EA2`) uses Fernet | New certificates are encrypted with **AES-256-GCM** (`crypto.encryption`, format `CVGCM1`). Legacy `storage.key` and `certvault.db` are **preserved** (never deleted or overwritten). Read-only Fernet fallback lets existing rows stay readable. A safe dry-run/backup migration script is provided. |
| **RSA signing target** | Signs canonical certificate data or Merkle root | Signs the hex Merkle root string with RSA-PSS + SHA-256 (`MGF1(SHA256)`, `PSS.MAX_LENGTH`) | Preserved identically via `crypto.signatures`. Existing `registrar_private.pem` / `registrar_public.pem` stay compatible and are never regenerated on startup. |
| **Merkle Tree format** | Suggests `H(0x00 \|\| digest)` / `H(0x01 \|\| left \|\| right)` with duplicate-odd rule | Uses `SHA256("LEAF\|" + key + "\|" + value)` and sorted `SHA256("NODE\|" + left + right)` with promote-odd rule | **Eman's ownership.** Preserved unchanged; `app.sha()` simply delegates to `crypto.hashing.sha256_hash()`. |
| **Verification route & QR** | Public verification page via QR code or share link | Existing route is `/verify/<token>` (expiring token, not `cert_no`). No QR code existed | QR encodes the **existing** `/verify/<token>` URL as an inline `data:image/png;base64,...` PNG image (compatible with the existing CSP `img-src 'self' data:`). Zero tokens are placed in filenames or public static paths. |
| **Verification precedence** | Integrity/signature failure must precede revoked/expired | `app.py` checks `revoked` → `expired` → `signature/proof` | **Eman/Farhad's ownership.** Order preserved in `app.py` to avoid silently altering team logic. Recommended for team review before final submission. |
| **Share-token storage** | Store token hashes instead of raw tokens | Stores raw `token` in `shares` table | **Farhad's ownership.** Schema left unchanged. |
| **Key management** | Separate key storage; no hardcoded secrets | Local files (`storage.key`, unencrypted `registrar_private.pem`) next to `certvault.db` | Added environment variable overrides (`CERTVAULT_AES_KEY`, `CERTVAULT_AES_KEY_FILE`, `CERTVAULT_RSA_PRIVATE_KEY_PATH`, `CERTVAULT_RSA_PUBLIC_KEY_PATH`, `CERTVAULT_RSA_PRIVATE_KEY_PASSWORD`) and `.gitignore` exclusions. |
| **Decryption failure handling** | Return generic failure on missing/tampered record | `verify()` could raise unhandled `InvalidToken` (HTTP 500) on tampered ciphertext | `verify()` now catches missing certificate records and `DecryptionError`, returning `INVALID LINK` or `TAMPERED` without exposing tracebacks or secrets. |

---

## 2. Package Layout

```text
crypto/
├── __init__.py       # Clean public re-exports
├── hashing.py        # SHA-256 hashing & constant-time verification
├── signatures.py     # RSA-PSS (SHA-256) key management, signing & verification
├── encryption.py     # AES-256-GCM storage encryption (+ legacy Fernet read helper)
└── qr.py             # Verification URL validation & in-memory QR PNG / data URI generation
scripts/
└── migrate_fernet_to_aesgcm.py  # Dry-run-by-default backup & migration tool
tests/
├── conftest.py
├── test_hashing.py
├── test_signatures.py
├── test_encryption.py
├── test_qr.py
└── test_integration.py
```

---

## 3. Module API Reference

### 3.1 `crypto.hashing`

| Function | Parameters | Returns | Notes |
|---|---|---|---|
| `sha256_hash(data)` | `data: bytes \| bytearray \| memoryview \| str` | `str` (64-char lowercase hex) | Strings are UTF-8 encoded strictly. Raises `TypeError` for invalid types. |
| `sha256_file(file_path, chunk_size=65536)` | `file_path: str \| PathLike`, `chunk_size: int > 0` | `str` (64-char lowercase hex) | Streams files safely; raises `FileNotFoundError` / `ValueError` for missing or non-file paths. |
| `canonical_json_bytes(data)` | `data: Any` (JSON-serializable) | `bytes` | Sorted keys, compact separators, UTF-8, `allow_nan=False`. |
| `sha256_json(data)` | `data: Any` | `str` (64-char lowercase hex) | Hashes `canonical_json_bytes(data)`. |
| `verify_hash(data, expected_digest)` | `data`, `expected_digest: str` | `bool` | Constant-time (`hmac.compare_digest`), case-insensitive hex. Returns `False` for malformed/empty digest. |
| `verify_file_hash(file_path, expected_digest)` | `file_path`, `expected_digest: str` | `bool` | Streaming file verification using `hmac.compare_digest`. |

### 3.2 `crypto.signatures`

Standard configuration: **RSA ≥ 2048-bit** (`public_exponent=65537`), **RSA-PSS**, **MGF1(SHA-256)**, **`salt_length=PSS.MAX_LENGTH`**, **SHA-256**. Keys use PKCS#8 PEM (private) and SubjectPublicKeyInfo PEM (public).

| Function | Parameters | Returns | Notes |
|---|---|---|---|
| `generate_rsa_keypair(key_size=2048, public_exponent=65537)` | `key_size >= 2048` | `(RSAPrivateKey, RSAPublicKey)` | Rejects weak keys `< 2048` bits. |
| `serialize_private_key(private_key, password=None)` | `RSAPrivateKey`, optional `bytes \| str` | `bytes` (PEM) | Uses `BestAvailableEncryption` if password given. |
| `serialize_public_key(public_key)` | `RSAPublicKey` | `bytes` (PEM) | SPKI PEM encoding. |
| `save_keypair(private_path, public_path, key_size=2048, password=None, overwrite=False)` | Paths, key size, optional password | `(RSAPrivateKey, RSAPublicKey)` | Refuses silent overwrite; best-effort `0600` perms on private key. |
| `load_private_key(source, password=None)` | File path or PEM `bytes`, optional password | `RSAPrivateKey` | Never leaks key bytes or password in error messages. Raises `KeyManagementError` on malformed PEM / wrong password. |
| `load_public_key(source)` | File path or PEM `bytes` | `RSAPublicKey` | Verifies loaded key is RSA ≥ 2048-bit. |
| `ensure_rsa_keypair(private_path, public_path, key_size=2048, password=None)` | Paths | `None` | Never regenerates an existing issuer private key; re-derives missing public key from existing private key. |
| `sign_data(data, private_key)` | `bytes \| str`, `RSAPrivateKey` | `bytes` (raw signature) | 256 bytes for RSA-2048. |
| `verify_signature(data, signature, public_key)` | `bytes \| str`, `bytes`, `RSAPublicKey` | `bool` | Returns `False` for modified data, wrong key, empty/invalid/non-bytes signature. |

### 3.3 `crypto.encryption`

Binary storage format stored in `certificates.encrypted_data`:

```text
b"CVGCM1" (6 bytes header) || nonce (12 random bytes) || ciphertext + GCM tag (16 bytes)
```

The `b"CVGCM1"` header (plus any optional `associated_data`) is bound as GCM AAD so tampering with the header, nonce, ciphertext, or authentication tag fails with `DecryptionError`.

| Function | Parameters | Returns | Notes |
|---|---|---|---|
| `generate_aes_key()` | — | `bytes` (32 bytes) | Cryptographically secure 256-bit key. |
| `encode_key(key)` / `decode_key(raw_key)` | 32-byte key / raw, 64-hex, or base64 | `str` / `bytes` | Validates exact 32-byte length without leaking key material. |
| `load_aes_key(key_file=None, env_var="CERTVAULT_AES_KEY")` | Optional path & env var name | `bytes` (32 bytes) | Env var takes precedence over key file. |
| `save_aes_key(key_file, key=None, overwrite=False)` | Path, optional key | `bytes` (32 bytes) | Stores URL-safe base64 key; refuses silent overwrite. |
| `encrypt_data(plaintext, key, associated_data=None)` | `bytes \| str`, 32-byte key, optional AAD | `bytes` (`CVGCM1...`) | Generates a fresh `os.urandom(12)` nonce per call. |
| `decrypt_data(encrypted_payload, key, associated_data=None)` | `bytes`, 32-byte key, optional AAD | `bytes` | Rejects truncated/non-`CVGCM1`/tampered data and wrong keys. |
| `encrypt_json(data, key, associated_data=None)` | JSON object, key, optional AAD | `bytes` | Deterministic compact UTF-8 JSON encrypted with AES-256-GCM. |
| `decrypt_json(encrypted_payload, key, associated_data=None)` | `bytes`, key, optional AAD | `Any` | Decrypts and parses UTF-8 JSON. |
| `is_aesgcm_payload(payload)` | `bytes` | `bool` | Checks `CVGCM1` header and minimum length (34 bytes). |
| `is_fernet_token(payload)` | `bytes` | `bool` | Detects legacy Fernet tokens (`gAAAAA...`). |
| `decrypt_legacy_fernet(token, fernet_key)` | `bytes`, Fernet key | `bytes` | **Read-only legacy compatibility & migration only.** Never used for new writes. |

### 3.4 `crypto.qr`

Uses `qrcode[pil]` with error correction level `M`. Targets **only** the existing `/verify/<token>` route.

| Function | Parameters | Returns | Notes |
|---|---|---|---|
| `build_verification_url(base_url, token)` | Origin URL, 8–256 char URL-safe token | `str` | Enforces `http`/`https`, forbids embedded credentials/query/fragment/path traversal. |
| `generate_qr_png(payload, box_size=8, border=4)` | Non-sensitive string | `bytes` (PNG) | Rejects empty/oversized/control-char payloads and forbidden sensitive markers (`PRIVATE KEY`, `claim=`, `password=`, `secret=`, `CVGCM1`, etc.). |
| `generate_qr_base64(payload, box_size=8, border=4)` | Payload | `str` | Base64 PNG. |
| `generate_qr_data_uri(payload, box_size=8, border=4)` | Payload | `str` | `data:image/png;base64,...` ready for `<img src>` under CSP `img-src 'self' data:`. |
| `generate_verification_qr_png(base_url, token, ...)` | Origin URL, share token | `bytes` (PNG) | Validates `/verify/<token>` format before encoding. |
| `generate_verification_qr_data_uri(base_url, token, ...)` | Origin URL, share token | `str` | Used directly in `app.py`'s `POST /share/<cert_id>` handler. |

---

## 4. Team Integration Examples

### For Eman (Hashing & RSA Merkle Root Signing)

```python
from crypto import (
    sha256_hash,
    verify_hash,
    load_private_key,
    load_public_key,
    sign_data,
    verify_signature,
)

# Hashing inside Merkle tree / claim code hashing
digest = sha256_hash(b"LEAF|degree|BS Computer Science")
is_same = verify_hash(b"LEAF|degree|BS Computer Science", digest)

# Signing the Merkle root (after computing root via Eman's merkle_tree)
private_key = load_private_key("registrar_private.pem", password=None)
signature = sign_data(root, private_key)

# Verifying the Merkle root signature
public_key = load_public_key("registrar_public.pem")
ok = verify_signature(root, signature, public_key)
```

### For Farhad (Optional Use in Revocation / Audit / Attack Demos)

```python
from crypto import (
    sha256_hash,
    verify_hash,
    load_aes_key,
    encrypt_json,
    decrypt_json,
    DecryptionError,
)

# Constant-time digest verification for hash-chained audit logs or claim hashes
valid = verify_hash(event_payload, stored_digest)

# Demonstrating AES-256-GCM tamper detection in an attack demo
key = load_aes_key(key_file="storage_aes.key")
blob = encrypt_json({"degree": "BS CS"}, key)
try:
    decrypt_json(blob[:-1] + bytes([blob[-1] ^ 1]), key)
except DecryptionError:
    print("Tampering detected!")
```

---

## 5. Key Configuration & Protection

Environment variables supported by `app.py` (all optional in local development):

| Variable | Purpose | Default |
|---|---|---|
| `CERTVAULT_AES_KEY` | Base64 or 64-hex 32-byte AES-256 key | Falls back to `storage_aes.key` |
| `CERTVAULT_AES_KEY_FILE` | Path to local AES-256 key file | `<app>/storage_aes.key` |
| `CERTVAULT_RSA_PRIVATE_KEY_PATH` | Path to issuer RSA PKCS#8 private key PEM | `<app>/registrar_private.pem` |
| `CERTVAULT_RSA_PUBLIC_KEY_PATH` | Path to issuer RSA SPKI public key PEM | `<app>/registrar_public.pem` |
| `CERTVAULT_RSA_PRIVATE_KEY_PASSWORD` | Passphrase if private key PEM is encrypted | `None` (unencrypted dev PEM) |

**Security rules:**
- Never commit `*.key`, `*.pem`, `*.db`, or `.env` files to Git (excluded in `.gitignore`).
- In production, supply keys via a secret manager or environment variables outside the database directory, and encrypt the RSA private key with a strong passphrase.
- Do not call `generate_rsa_keypair()` on every startup; `ensure_rsa_keypair()` preserves existing issuer keys.

---

## 6. Safe Legacy Fernet → AES-256-GCM Migration Procedure

Existing `certvault.db` row `CV-7F375EA2` was originally encrypted with Fernet using `storage.key`. It continues to decrypt via read-only legacy compatibility. To migrate existing rows safely:

```powershell
# 1. Inspect database without making changes
py scripts/migrate_fernet_to_aesgcm.py --dry-run

# 2. Create a timestamped backup and re-encrypt legacy Fernet rows to AES-256-GCM
py scripts/migrate_fernet_to_aesgcm.py --apply
```

The migration tool:
- Never relabels Fernet ciphertext as AES-256-GCM.
- Decrypts each Fernet record, re-encrypts with AES-256-GCM, and verifies round-trip equality before committing inside one SQLite transaction.
- Creates a `certvault.backup-<timestamp>.db` copy before modifying anything.
- Keeps `storage.key` intact so backups remain recoverable.

---

## 7. Running the Automated Tests (Windows PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install pytest zxing-cpp
pytest -v
```

Note: `pytest` and `zxing-cpp` are test-only tools (used to run the suite and decode generated QR PNG images in `tests/test_qr.py` and `tests/test_integration.py`) and are intentionally excluded from runtime `requirements.txt`.
