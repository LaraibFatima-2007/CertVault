"""Safe migration utility: legacy Fernet -> AES-256-GCM (CVGCM1).

Usage (PowerShell):
    # Inspect database without modifying anything (default)
    py scripts/migrate_fernet_to_aesgcm.py --dry-run

    # Create a timestamped backup and migrate legacy Fernet rows
    py scripts/migrate_fernet_to_aesgcm.py --apply

Safety guarantees:
    - Never deletes or overwrites ``storage.key`` or the backup database.
    - Never relabels Fernet ciphertext as AES-256-GCM; decrypts each record
      with Fernet, re-encrypts with AES-256-GCM, and verifies round-trip
      equality before committing inside a single SQLite transaction.
    - Skips rows already encrypted with ``CVGCM1``.
    - Never prints certificate plaintext, keys, or secrets to stdout.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crypto.encryption import (  # noqa: E402
    DecryptionError,
    decrypt_data,
    decrypt_legacy_fernet,
    encrypt_data,
    is_aesgcm_payload,
    is_fernet_token,
    load_aes_key,
    save_aes_key,
)


def migrate_database(
    db_path: Path,
    fernet_key_path: Path,
    aes_key_path: Path,
    apply: bool = False,
) -> dict[str, int]:
    """Inspect or migrate ``certificates.encrypted_data`` from Fernet to AES-256-GCM.

    Returns counts: ``{"total", "already_aesgcm", "fernet_found", "migrated", "failed", "unknown"}``.
    """
    if not db_path.exists():
        raise FileNotFoundError(f"Database not found: {db_path}")

    stats = {
        "total": 0,
        "already_aesgcm": 0,
        "fernet_found": 0,
        "migrated": 0,
        "failed": 0,
        "unknown": 0,
    }

    with sqlite3.connect(db_path) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute("SELECT id, cert_no, encrypted_data FROM certificates ORDER BY id").fetchall()

    stats["total"] = len(rows)
    fernet_rows = []
    for row in rows:
        blob = row["encrypted_data"]
        if is_aesgcm_payload(blob):
            stats["already_aesgcm"] += 1
        elif is_fernet_token(blob):
            stats["fernet_found"] += 1
            fernet_rows.append(row)
        else:
            stats["unknown"] += 1
            print(f"[WARN] Unknown ciphertext format for cert_no={row['cert_no']} (id={row['id']})")

    if not fernet_rows:
        return stats

    if not fernet_key_path.exists():
        raise FileNotFoundError(
            f"Legacy Fernet key file not found ({fernet_key_path}); cannot decrypt legacy rows."
        )
    fernet_key = fernet_key_path.read_bytes()

    if not apply:
        # Validate decryptability in dry-run without writing keys or DB changes.
        for row in fernet_rows:
            try:
                _ = decrypt_legacy_fernet(row["encrypted_data"], fernet_key)
                print(f"[DRY-RUN] Ready to migrate cert_no={row['cert_no']} (id={row['id']})")
            except DecryptionError:
                stats["failed"] += 1
                print(f"[ERROR] Failed to decrypt cert_no={row['cert_no']} (id={row['id']})")
        return stats

    # Ensure AES-256-GCM key exists (env var takes precedence).
    if os.environ.get("CERTVAULT_AES_KEY", "").strip() or aes_key_path.exists():
        aes_key = load_aes_key(key_file=aes_key_path, env_var="CERTVAULT_AES_KEY")
    else:
        aes_key = save_aes_key(aes_key_path, overwrite=False)
        print(f"[INFO] Generated new AES-256-GCM key file: {aes_key_path.name}")

    # Create timestamped backup before applying any change.
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = db_path.with_name(f"{db_path.stem}.backup-{stamp}{db_path.suffix}")
    shutil.copy2(db_path, backup_path)
    print(f"[INFO] Backup created: {backup_path}")

    updates = []
    for row in fernet_rows:
        try:
            plaintext = decrypt_legacy_fernet(row["encrypted_data"], fernet_key)
            new_blob = encrypt_data(plaintext, aes_key)
            roundtrip = decrypt_data(new_blob, aes_key)
            if roundtrip != plaintext:
                raise DecryptionError("Round-trip plaintext verification mismatch.")
            updates.append((new_blob, row["id"]))
        except Exception as exc:
            stats["failed"] += 1
            print(f"[ERROR] Could not migrate cert_no={row['cert_no']} (id={row['id']}): {exc}")

    if stats["failed"] > 0:
        print("[ABORT] Errors detected; database was NOT modified.")
        return stats

    with sqlite3.connect(db_path) as con:
        con.execute("BEGIN")
        con.executemany("UPDATE certificates SET encrypted_data=? WHERE id=?", updates)
        con.commit()
    stats["migrated"] = len(updates)
    return stats


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely migrate CertVault certificate records from Fernet to AES-256-GCM."
    )
    parser.add_argument("--db", type=Path, default=PROJECT_ROOT / "certvault.db")
    parser.add_argument("--fernet-key", type=Path, default=PROJECT_ROOT / "storage.key")
    parser.add_argument("--aes-key", type=Path, default=PROJECT_ROOT / "storage_aes.key")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="Inspect only (default).")
    group.add_argument("--apply", action="store_true", help="Back up DB and apply migration.")
    args = parser.parse_args()

    stats = migrate_database(
        db_path=args.db,
        fernet_key_path=args.fernet_key,
        aes_key_path=args.aes_key,
        apply=args.apply,
    )
    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"[{mode}] Summary: {stats}")
    return 0 if stats["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
