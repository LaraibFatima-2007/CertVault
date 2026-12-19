"""Integration tests verifying Laraib's crypto + QR layer inside Eman's Flask app."""

from __future__ import annotations

import base64
import re
import sqlite3
import sys
from pathlib import Path

from crypto.encryption import decrypt_json, is_aesgcm_payload, is_fernet_token, load_aes_key
from crypto.qr import QRGenerationError
from tests.test_qr import _decode_qr_png

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.migrate_fernet_to_aesgcm import migrate_database  # noqa: E402


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "CSRF token input not found in HTML response."
    return match.group(1)


def _login(client, username: str, password: str) -> None:
    resp = client.get("/login")
    assert resp.status_code == 200
    token = _extract_csrf(resp.get_data(as_text=True))
    login_resp = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert "Dashboard" in login_resp.get_data(as_text=True)


def _logout(client) -> None:
    resp = client.get("/dashboard")
    token = _extract_csrf(resp.get_data(as_text=True))
    client.post("/logout", data={"csrf_token": token}, follow_redirects=True)


def test_full_issue_claim_share_qr_verify_and_tamper_detection(isolated_app):
    client = isolated_app.app.test_client()

    # 1. Registrar issues a certificate.
    _login(client, "registrar", "Registrar123!")
    issue_page = client.get("/issue")
    csrf = _extract_csrf(issue_page.get_data(as_text=True))
    issued_resp = client.post(
        "/issue",
        data={
            "csrf_token": csrf,
            "student_name": "Sara Ahmed",
            "student_id": "2024-CS-202",
            "degree": "BS Software Engineering",
            "department": "SEECS",
            "graduation_year": "2026",
            "cgpa": "3.75",
            "expiry": "2030-01-01",
        },
    )
    assert issued_resp.status_code == 200
    issued_html = issued_resp.get_data(as_text=True)
    cert_no = re.search(r"<h2>(CV-[A-F0-9]{8})</h2>", issued_html).group(1)
    claim_code = re.search(r'<div class="code">([^<]+)</div>', issued_html).group(1)

    # Confirm DB stores AES-256-GCM (CVGCM1), NOT Fernet or plaintext.
    with sqlite3.connect(isolated_app.DB) as con:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM certificates WHERE cert_no=?", (cert_no,)).fetchone()
    assert row is not None
    blob = row["encrypted_data"]
    assert is_aesgcm_payload(blob) is True
    assert is_fernet_token(blob) is False
    assert b"Sara Ahmed" not in blob

    aes_key = load_aes_key(key_file=isolated_app.AES_KEY_FILE)
    decrypted = decrypt_json(blob, aes_key)
    assert decrypted["student_name"] == "Sara Ahmed"
    assert decrypted["expiry_date"] == "2030-01-01"
    assert isolated_app.verify_signature(row["merkle_root"], row["signature"]) is True

    # 2. Student claims the certificate.
    _logout(client)
    _login(client, "student", "Student123!")
    claim_page = client.get("/claim")
    csrf = _extract_csrf(claim_page.get_data(as_text=True))
    claim_resp = client.post(
        "/claim",
        data={"csrf_token": csrf, "cert_no": cert_no, "code": claim_code},
        follow_redirects=True,
    )
    assert "Certificate successfully claimed." in claim_resp.get_data(as_text=True)

    # 3. Student creates selective share link + QR code.
    share_page = client.get(f"/share/{row['id']}")
    assert share_page.status_code == 200
    csrf = _extract_csrf(share_page.get_data(as_text=True))
    share_resp = client.post(
        f"/share/{row['id']}",
        data={
            "csrf_token": csrf,
            "fields": ["student_name", "degree"],
            "minutes": "60",
        },
    )
    assert share_resp.status_code == 200
    share_html = share_resp.get_data(as_text=True)
    uri_match = re.search(r'src="(data:image/png;base64,[A-Za-z0-9+/=]+)"', share_html)
    assert uri_match, "Inline QR data URI missing on share_created page."
    png_bytes = base64.b64decode(uri_match.group(1).split(",", 1)[1])
    qr_url = _decode_qr_png(png_bytes)
    assert "/verify/" in qr_url
    assert claim_code not in qr_url
    assert "Sara" not in qr_url

    # Ensure download filename does not leak the share token.
    token = qr_url.rsplit("/verify/", 1)[1]
    assert 'download="certvault-verification-qr.png"' in share_html
    assert f"download=\"{token}" not in share_html

    # 4. Public employer opens the QR URL (no login needed).
    _logout(client)
    verify_resp = client.get(f"/verify/{token}")
    verify_html = verify_resp.get_data(as_text=True)
    assert "GENUINE" in verify_html
    assert "Sara Ahmed" in verify_html
    assert "BS Software Engineering" in verify_html
    # Unselected CGPA must NOT be leaked.
    assert "3.75" not in verify_html

    # 5. Tamper with stored AES-256-GCM ciphertext -> verify returns TAMPERED (no 500 error).
    with sqlite3.connect(isolated_app.DB) as con:
        tampered = bytearray(blob)
        tampered[-1] ^= 0x55
        con.execute("UPDATE certificates SET encrypted_data=? WHERE id=?", (bytes(tampered), row["id"]))
        con.commit()
    tampered_resp = client.get(f"/verify/{token}")
    assert tampered_resp.status_code == 200
    assert "TAMPERED" in tampered_resp.get_data(as_text=True)
    assert "Traceback" not in tampered_resp.get_data(as_text=True)


def test_qr_error_does_not_break_share_creation(isolated_app, monkeypatch):
    client = isolated_app.app.test_client()
    _login(client, "registrar", "Registrar123!")
    csrf = _extract_csrf(client.get("/issue").get_data(as_text=True))
    issued_html = client.post(
        "/issue",
        data={
            "csrf_token": csrf,
            "student_name": "Ali Raza",
            "student_id": "2024-CS-303",
            "degree": "BS Data Science",
            "department": "SEECS",
            "graduation_year": "2026",
            "cgpa": "3.50",
            "expiry": "2030-01-01",
        },
    ).get_data(as_text=True)
    cert_no = re.search(r"<h2>(CV-[A-F0-9]{8})</h2>", issued_html).group(1)
    claim_code = re.search(r'<div class="code">([^<]+)</div>', issued_html).group(1)

    with sqlite3.connect(isolated_app.DB) as con:
        cert_id = con.execute("SELECT id FROM certificates WHERE cert_no=?", (cert_no,)).fetchone()[0]

    _logout(client)
    _login(client, "student", "Student123!")
    csrf = _extract_csrf(client.get("/claim").get_data(as_text=True))
    client.post("/claim", data={"csrf_token": csrf, "cert_no": cert_no, "code": claim_code})

    def _boom(*_args, **_kwargs):
        raise QRGenerationError("simulated failure")

    monkeypatch.setattr(isolated_app, "generate_verification_qr_data_uri", _boom)
    csrf = _extract_csrf(client.get(f"/share/{cert_id}").get_data(as_text=True))
    resp = client.post(f"/share/{cert_id}", data={"csrf_token": csrf, "fields": ["degree"], "minutes": "30"})
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Share link created" in html
    assert "QR code generation failed" in html


def test_legacy_fernet_migration_on_copy_preserves_signature_and_data(legacy_db_copy, tmp_path):
    db_copy, fernet_key_copy = legacy_db_copy
    aes_key_copy = tmp_path / "migrated_aes.key"

    # Dry run must leave Fernet data untouched.
    dry = migrate_database(db_copy, fernet_key_copy, aes_key_copy, apply=False)
    assert dry["fernet_found"] >= 1
    assert dry["migrated"] == 0
    assert dry["failed"] == 0
    assert not aes_key_copy.exists()

    # Apply creates backup and migrates to AES-256-GCM without altering original data.
    applied = migrate_database(db_copy, fernet_key_copy, aes_key_copy, apply=True)
    assert applied["migrated"] == dry["fernet_found"]
    assert applied["failed"] == 0
    assert list(tmp_path.glob("certvault_copy.backup-*.db"))
    assert fernet_key_copy.exists()  # Legacy key preserved!

    aes_key = load_aes_key(key_file=aes_key_copy)
    with sqlite3.connect(db_copy) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute("SELECT cert_no, encrypted_data, merkle_root, signature FROM certificates").fetchall()
    for r in rows:
        assert is_aesgcm_payload(r["encrypted_data"]) is True
        data = decrypt_json(r["encrypted_data"], aes_key)
        assert isinstance(data, dict) and data

    # Re-running apply must be idempotent (0 new migrations).
    rerun = migrate_database(db_copy, fernet_key_copy, aes_key_copy, apply=True)
    assert rerun["already_aesgcm"] == applied["total"]
    assert rerun["fernet_found"] == 0
    assert rerun["migrated"] == 0


def test_merkle_tree_expiry_and_existing_issuer_key_compatibility(isolated_app, legacy_db_copy, monkeypatch):
    """Verify Eman's Merkle tree, expiry checks, and legacy Fernet read fallback still work."""
    db_copy, fernet_key_copy = legacy_db_copy
    # Point isolated_app to copied real legacy DB/key + real issuer RSA keys (read-only).
    monkeypatch.setattr(isolated_app, "DB", str(db_copy))
    monkeypatch.setattr(isolated_app, "KEY_FILE", str(fernet_key_copy))
    monkeypatch.setattr(isolated_app, "PRIVATE_FILE", str(PROJECT_ROOT / "registrar_private.pem"))
    monkeypatch.setattr(isolated_app, "PUBLIC_FILE", str(PROJECT_ROOT / "registrar_public.pem"))

    # Merkle tree & proof check using Laraib's sha256_hash via app.sha().
    sample_fields = {
        "student_name": "Nadia Malik",
        "student_id": "2023-CS-010",
        "degree": "BS CS",
        "expiry_date": "2020-01-01",
    }
    root, _levels = isolated_app.merkle_tree(sample_fields)
    proof = isolated_app.merkle_proof(sample_fields, "degree")
    assert isolated_app.verify_proof("degree", "BS CS", proof, root) is True
    assert isolated_app.verify_proof("degree", "MS CS", proof, root) is False

    # Existing issuer RSA keypair signs and verifies the root without key regeneration.
    sig = isolated_app.sign_root(root)
    assert isolated_app.verify_signature(root, sig) is True
    assert isolated_app.verify_signature("0" * 64, sig) is False

    # Existing legacy Fernet certificate in copied DB still decrypts and verifies its RSA signature.
    with sqlite3.connect(db_copy) as con:
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT * FROM certificates ORDER BY id LIMIT 1").fetchone()
    assert is_fernet_token(row["encrypted_data"]) is True
    legacy_data = isolated_app.decrypt_certificate_data(row["encrypted_data"])
    assert isinstance(legacy_data, dict) and "student_name" in legacy_data
    recomputed_root, _ = isolated_app.merkle_tree(legacy_data)
    assert recomputed_root == row["merkle_root"]
    assert isolated_app.verify_signature(row["merkle_root"], row["signature"]) is True

    # Test expiry check via /verify/<token> with an expired AES-encrypted certificate.
    expired_fields = dict(sample_fields)
    exp_root, _ = isolated_app.merkle_tree(expired_fields)
    exp_sig = isolated_app.sign_root(exp_root)
    exp_enc = isolated_app.encrypt_certificate_data(expired_fields)
    with sqlite3.connect(db_copy) as con:
        cur = con.execute(
            """INSERT INTO certificates(cert_no,owner_id,encrypted_data,merkle_root,signature,expiry,revoked,claimed,claim_hash,created_at)
               VALUES('CV-EXP00001',2,?,?,?,'2020-01-01',0,1,NULL,'2020-01-01T00:00:00+00:00')""",
            (exp_enc, exp_root, exp_sig),
        )
        exp_id = cur.lastrowid
        con.execute(
            "INSERT INTO shares(token,cert_id,fields,expires_at,created_at) VALUES('EXPIRED_CERT_TOKEN_12345',?,'[\"student_name\"]','2099-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')",
            (exp_id,),
        )
        con.commit()

    client = isolated_app.app.test_client()
    resp = client.get("/verify/EXPIRED_CERT_TOKEN_12345")
    assert resp.status_code == 200
    assert "EXPIRED" in resp.get_data(as_text=True)
