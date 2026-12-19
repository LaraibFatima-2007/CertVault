"""QR code generation utilities for CertVault verification links.

Design constraints:
    - Reuses the existing ``/verify/<token>`` verification route (never creates a
      duplicate verification endpoint).
    - Generates PNG images in memory (or base64 ``data:`` URIs compatible with
      the existing CSP ``img-src 'self' data:``), so tokens are never exposed in
      filenames, public static directories, or server image paths.
    - Rejects payloads containing private keys, passwords, raw claim codes, or
      other forbidden sensitive markers.
"""

from __future__ import annotations

import base64
import io
import re
from urllib.parse import urlsplit

import qrcode
from qrcode.constants import ERROR_CORRECT_M

# Only URL-safe characters matching secrets.token_urlsafe are permitted in tokens.
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,256}$")
_VERIFY_PATH_RE = re.compile(r"^/verify/([A-Za-z0-9_-]{8,256})$")

_FORBIDDEN_SUBSTRINGS = (
    "PRIVATE KEY",
    "password=",
    "passwd=",
    "claim=",
    "claim_code=",
    "secret=",
    "aes_key=",
    "storage.key",
    "CVGCM1",
)

_MAX_PAYLOAD_LENGTH = 512


class QRGenerationError(ValueError):
    """Raised when a QR payload is invalid, unsafe, or cannot be rendered."""


def _validate_box_and_border(box_size: int, border: int) -> None:
    if not isinstance(box_size, int) or isinstance(box_size, bool) or not (1 <= box_size <= 40):
        raise QRGenerationError("box_size must be an integer between 1 and 40.")
    if not isinstance(border, int) or isinstance(border, bool) or not (1 <= border <= 20):
        raise QRGenerationError("border must be an integer between 1 and 20.")


def _check_payload_safety(payload: str) -> str:
    if not isinstance(payload, str):
        raise TypeError(f"QR payload must be a str; got {type(payload).__name__}.")
    cleaned = payload.strip()
    if not cleaned:
        raise QRGenerationError("QR payload must not be empty.")
    if len(cleaned) > _MAX_PAYLOAD_LENGTH:
        raise QRGenerationError(
            f"QR payload exceeds maximum allowed length ({_MAX_PAYLOAD_LENGTH})."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise QRGenerationError("QR payload must not contain control characters.")

    lowered = cleaned.lower()
    for forbidden in _FORBIDDEN_SUBSTRINGS:
        if forbidden.lower() in lowered:
            raise QRGenerationError(
                "Refusing to encode potentially sensitive data inside a QR code."
            )
    return cleaned


def build_verification_url(base_url: str, token: str) -> str:
    """Build and validate a CertVault ``/verify/<token>`` URL.

    Args:
        base_url: Application origin, e.g. ``"http://127.0.0.1:5000/"``.
        token: Share verification token produced by the existing share workflow.

    Returns:
        Normalized verification URL string.

    Raises:
        QRGenerationError: If ``base_url`` or ``token`` is invalid or unsafe.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise QRGenerationError("base_url must be a non-empty URL string.")
    if not isinstance(token, str) or not _TOKEN_RE.match(token.strip()):
        raise QRGenerationError(
            "token must be an 8-256 character URL-safe verification token."
        )

    parsed = urlsplit(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise QRGenerationError("base_url must use http or https with a valid host.")
    if parsed.username or parsed.password:
        raise QRGenerationError("base_url must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise QRGenerationError("base_url must not contain query parameters or fragments.")

    clean_token = token.strip()
    origin = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    url = f"{origin}/verify/{clean_token}"
    return _check_payload_safety(url)


def _validate_verification_url(url: str) -> str:
    cleaned = _check_payload_safety(url)
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise QRGenerationError("QR URL must use http or https with a valid host.")
    if parsed.username or parsed.password:
        raise QRGenerationError("QR URL must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise QRGenerationError(
            "Verification QR URL must not include query parameters or fragments."
        )
    if not _VERIFY_PATH_RE.match(parsed.path):
        raise QRGenerationError(
            "Verification QR URL path must match /verify/<token>."
        )
    return cleaned


def generate_qr_png(
    payload: str,
    box_size: int = 8,
    border: int = 4,
) -> bytes:
    """Render a PNG QR code image in memory for a validated payload.

    Args:
        payload: Non-empty, non-sensitive text/URL to encode.
        box_size: Pixel width/height of each QR module (1–40).
        border: Quiet-zone border width in modules (1–20).

    Returns:
        Raw PNG image bytes.
    """
    _validate_box_and_border(box_size, border)
    safe_payload = _check_payload_safety(payload)

    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(safe_payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()


def generate_qr_base64(
    payload: str,
    box_size: int = 8,
    border: int = 4,
) -> str:
    """Render a QR code PNG and return it as a standard base64 ASCII string."""
    png_bytes = generate_qr_png(payload, box_size=box_size, border=border)
    return base64.b64encode(png_bytes).decode("ascii")


def generate_qr_data_uri(
    payload: str,
    box_size: int = 8,
    border: int = 4,
) -> str:
    """Render a QR code PNG and return an inline ``data:image/png;base64,...`` URI."""
    encoded = generate_qr_base64(payload, box_size=box_size, border=border)
    return f"data:image/png;base64,{encoded}"


def generate_verification_qr_png(
    base_url: str,
    token: str,
    box_size: int = 8,
    border: int = 4,
) -> bytes:
    """Build a validated ``/verify/<token>`` URL and encode it as PNG bytes."""
    url = _validate_verification_url(build_verification_url(base_url, token))
    return generate_qr_png(url, box_size=box_size, border=border)


def generate_verification_qr_data_uri(
    base_url: str,
    token: str,
    box_size: int = 8,
    border: int = 4,
) -> str:
    """Build a validated ``/verify/<token>`` URL and encode it as a PNG data URI."""
    url = _validate_verification_url(build_verification_url(base_url, token))
    return generate_qr_data_uri(url, box_size=box_size, border=border)
