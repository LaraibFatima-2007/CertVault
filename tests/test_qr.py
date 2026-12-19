"""Unit tests for crypto.qr (QR code generation and decoding)."""

from __future__ import annotations

import base64
import io

import pytest
from PIL import Image

from crypto.qr import (
    QRGenerationError,
    build_verification_url,
    generate_qr_base64,
    generate_qr_data_uri,
    generate_qr_png,
    generate_verification_qr_data_uri,
    generate_verification_qr_png,
)


def _decode_qr_png(png_bytes: bytes) -> str:
    """Decode a PNG QR image using an installed decoder library."""
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    try:
        import zxingcpp  # type: ignore[import-not-found]

        results = zxingcpp.read_barcodes(img)
        assert results, "zxingcpp failed to detect any QR code."
        return results[0].text
    except ImportError:
        pass

    try:
        import cv2  # type: ignore[import-not-found]
        import numpy as np  # type: ignore[import-not-found]

        arr = np.array(img)[:, :, ::-1]  # RGB -> BGR
        detector = cv2.QRCodeDetector()
        text, _, _ = detector.detectAndDecode(arr)
        assert text, "OpenCV QRCodeDetector failed to decode QR code."
        return text
    except ImportError as exc:
        pytest.fail(
            "No QR decoder installed for test verification (install zxing-cpp or opencv-python-headless)."
        )
        raise exc


def test_build_verification_url_matches_existing_route():
    token = "AbCdEfGhIjKlMnOpQrStUvWx_12345"
    url = build_verification_url("http://127.0.0.1:5000/", token)
    assert url == f"http://127.0.0.1:5000/verify/{token}"

    https_url = build_verification_url("https://certvault.example.edu", token)
    assert https_url == f"https://certvault.example.edu/verify/{token}"


def test_generate_and_decode_verification_qr():
    token = "SafeToken_0123456789abcdefXYZ"
    expected_url = f"http://127.0.0.1:5000/verify/{token}"

    png_bytes = generate_verification_qr_png("http://127.0.0.1:5000/", token)
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert _decode_qr_png(png_bytes) == expected_url

    data_uri = generate_verification_qr_data_uri("http://127.0.0.1:5000/", token)
    assert data_uri.startswith("data:image/png;base64,")
    decoded_png = base64.b64decode(data_uri.split(",", 1)[1])
    assert _decode_qr_png(decoded_png) == expected_url


def test_qr_helpers_roundtrip():
    payload = "http://127.0.0.1:5000/verify/TestRoundtripToken12345"
    b64 = generate_qr_base64(payload)
    png = generate_qr_png(payload)
    assert base64.b64decode(b64) == png
    assert generate_qr_data_uri(payload) == f"data:image/png;base64,{b64}"
    assert _decode_qr_png(png) == payload


def test_reject_sensitive_and_invalid_qr_payloads():
    with pytest.raises(QRGenerationError):
        generate_qr_png("-----BEGIN PRIVATE KEY-----\nSECRET")
    with pytest.raises(QRGenerationError):
        generate_qr_png("http://127.0.0.1:5000/verify/abc12345?claim=rawclaim")
    with pytest.raises(QRGenerationError):
        generate_qr_png("http://127.0.0.1:5000/verify/abc12345?password=123")
    with pytest.raises(QRGenerationError):
        generate_qr_png("   ")
    with pytest.raises(QRGenerationError):
        generate_qr_png("a" * 600)
    with pytest.raises(QRGenerationError):
        build_verification_url("ftp://example.com", "ValidToken12345")
    with pytest.raises(QRGenerationError):
        build_verification_url("http://user:pass@example.com", "ValidToken12345")
    with pytest.raises(QRGenerationError):
        build_verification_url("http://127.0.0.1:5000", "bad token!")
    with pytest.raises(QRGenerationError):
        build_verification_url("http://127.0.0.1:5000", "../admin")
    with pytest.raises(QRGenerationError):
        generate_verification_qr_png("http://127.0.0.1:5000", "short")
    with pytest.raises(QRGenerationError):
        generate_qr_png("http://127.0.0.1:5000/verify/ValidToken12345", box_size=0)
