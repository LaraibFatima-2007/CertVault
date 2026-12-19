"""Shared pytest fixtures for CertVault crypto and integration tests."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crypto.encryption import encode_key, generate_aes_key  # noqa: E402
from crypto.signatures import generate_rsa_keypair, save_keypair  # noqa: E402


@pytest.fixture()
def rsa_keypair():
    """Fresh development-only RSA-2048 keypair."""
    return generate_rsa_keypair(key_size=2048)


@pytest.fixture()
def aes_key():
    """Fresh development-only 32-byte AES-256 key."""
    return generate_aes_key()


@pytest.fixture()
def isolated_app(tmp_path, monkeypatch):
    """Configure CertVault Flask app against isolated temp DB and dev-only keys."""
    import app as certvault_app

    db_path = tmp_path / "test_certvault.db"
    aes_key_path = tmp_path / "test_aes.key"
    priv_path = tmp_path / "test_private.pem"
    pub_path = tmp_path / "test_public.pem"
    legacy_key_path = tmp_path / "legacy_storage.key"

    dev_aes_key = generate_aes_key()
    aes_key_path.write_text(encode_key(dev_aes_key), encoding="ascii")
    save_keypair(priv_path, pub_path, key_size=2048)

    monkeypatch.delenv("CERTVAULT_AES_KEY", raising=False)
    monkeypatch.delenv("CERTVAULT_RSA_PRIVATE_KEY_PASSWORD", raising=False)
    monkeypatch.setattr(certvault_app, "DB", str(db_path))
    monkeypatch.setattr(certvault_app, "AES_KEY_FILE", str(aes_key_path))
    monkeypatch.setattr(certvault_app, "KEY_FILE", str(legacy_key_path))
    monkeypatch.setattr(certvault_app, "PRIVATE_FILE", str(priv_path))
    monkeypatch.setattr(certvault_app, "PUBLIC_FILE", str(pub_path))

    # Clear rate limiter buckets between tests.
    certvault_app.REQUEST_BUCKETS.clear()
    certvault_app.init_keys()
    certvault_app.init_db()
    certvault_app.app.config["TESTING"] = True
    return certvault_app


@pytest.fixture()
def legacy_db_copy(tmp_path):
    """Copy real project certvault.db and storage.key into tmp_path for read-only migration tests."""
    src_db = PROJECT_ROOT / "certvault.db"
    src_key = PROJECT_ROOT / "storage.key"
    if not src_db.exists() or not src_key.exists():
        pytest.skip("Legacy certvault.db or storage.key not present.")
    dst_db = tmp_path / "certvault_copy.db"
    dst_key = tmp_path / "storage_copy.key"
    shutil.copy2(src_db, dst_db)
    shutil.copy2(src_key, dst_key)
    return dst_db, dst_key
