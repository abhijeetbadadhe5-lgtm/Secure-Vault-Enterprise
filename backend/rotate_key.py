"""Replace the key that protects every file key, without re-encrypting files.

Stop the app first, then run: python -m backend.rotate_key

Old key files are kept: earlier backups and unused two-factor recovery codes
still refer to them. An interrupted run is safe to repeat, because every
record names the key it needs.
"""

import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.api import vault_binary
from backend.app.core.env_file import ENV_PATH
from backend.app.security import two_factor
from backend.app.security.key_wrapping import generate_kek
from backend.app.security.practice_document_service import _aad as text_aad
from backend.app.security.windows_kek_store import (
    load_protected_kek,
    save_protected_kek
)
from backend.key_backup import check_documents, require_setup
from backend.setup_vault import prepare_vault, restrict_to_current_user


KEY_ID_SETTING = "SECUREVAULT_UPLOAD_KEK_ID"


class Rewrapper:
    """Move wrapped file keys from any old key to the new one."""

    def __init__(self, key_dir, new_key_id):
        self.key_dir = key_dir
        self.new_key_id = new_key_id
        self.keks = {}

    def kek(self, key_id):
        if key_id not in self.keks:
            self.keks[key_id] = load_protected_kek(
                self.key_dir, key_id)["kek"]

        return self.keks[key_id]

    def __call__(self, key_id, nonce, wrapped, context):
        dek = AESGCM(self.kek(key_id)).decrypt(nonce, wrapped, context)
        new_nonce = os.urandom(12)
        return new_nonce, AESGCM(self.kek(self.new_key_id)).encrypt(
            new_nonce, dek, context
        )


def rewrap_all(database, select, update_one):
    """Update rows in one transaction and count the unreadable ones."""

    failed = 0

    with closing(sqlite3.connect(database, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.isolation_level = None
        db.execute("BEGIN IMMEDIATE")

        try:
            for row in db.execute(select).fetchall():
                try:
                    statement, values = update_one(row)
                except Exception:
                    # Damaged before this run. Leave it as it is.
                    failed += 1
                    continue

                db.execute(statement, values)

            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    return failed


def replace_setting(name, value):
    """Rewrite one .env value without a moment where the file is partial."""

    lines = [
        f"{name}={value}" if line.partition("=")[0].strip() == name else line
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines()
    ]
    temporary = ENV_PATH.with_name(".env.new")
    temporary.touch()
    restrict_to_current_user(
        temporary, os.environ["SECUREVAULT_UPLOAD_WINDOWS_SID"]
    )

    with temporary.open("w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")
        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary, ENV_PATH)


def rotate():
    require_setup()
    prepare_vault()

    key_dir = Path(os.environ["SECUREVAULT_UPLOAD_KEK_DIR"])
    old_key_id = os.environ[KEY_ID_SETTING]
    new_key_id = f"vault-kek-{secrets.token_hex(4)}"
    save_protected_kek(key_dir, new_key_id, generate_kek())
    rewrap = Rewrapper(key_dir, new_key_id)

    def text_document(row):
        nonce, wrapped = rewrap(
            row["key_id"], row["wrap_nonce"], row["wrapped_dek"],
            text_aad("key", row["owner_user_id"], row["document_id"],
                     row["storage_id"], row["filename"])
        )
        return (
            "UPDATE encrypted_document_keys SET key_id = ?, wrap_nonce = ?, "
            "wrapped_dek = ? WHERE document_id = ?",
            (new_key_id, nonce, wrapped, row["document_id"])
        )

    def binary_file(row):
        nonce, wrapped = rewrap(
            row["key_id"] or old_key_id, row["wrap_nonce"],
            row["wrapped_dek"],
            vault_binary._aad(row["owner_id"], row["id"], row["storage_id"],
                              row["filename"]) + b"|key"
        )
        return (
            "UPDATE binary_documents SET key_id = ?, wrap_nonce = ?, "
            "wrapped_dek = ? WHERE id = ?",
            (new_key_id, nonce, wrapped, row["id"])
        )

    def two_factor_secret(row):
        secret = two_factor.decrypt_secret(row["user_id"], row)
        key_id, nonce, sealed = two_factor.encrypt_secret(
            row["user_id"], secret, new_key_id
        )
        # Recovery codes are stored as hashes, so they stay on their old key.
        return (
            "UPDATE user_two_factor SET recovery_key_id = "
            "COALESCE(recovery_key_id, key_id), key_id = ?, nonce = ?, "
            "secret = ? WHERE user_id = ?",
            (key_id, nonce, sealed, row["user_id"])
        )

    main_db = os.environ["SECUREVAULT_UPLOAD_DB_PATH"]
    failed = rewrap_all(
        main_db,
        "SELECT k.*, d.owner_user_id, d.filename "
        "FROM encrypted_document_keys k "
        "JOIN owned_documents d ON d.id = k.document_id",
        text_document
    )
    failed += rewrap_all(
        vault_binary.BINARY_DB,
        "SELECT * FROM binary_documents WHERE status = 'ready'",
        binary_file
    )
    failed += rewrap_all(
        main_db, "SELECT * FROM user_two_factor", two_factor_secret
    )

    replace_setting(KEY_ID_SETTING, new_key_id)
    os.environ[KEY_ID_SETTING] = new_key_id

    print(f"New key in use: {new_key_id}")

    if failed:
        print(f"{failed} record(s) could not be read and were left unchanged.")

    print("Make a new key backup now: python -m backend.key_backup export FILE")

    return check_documents() and not failed


def main():
    try:
        succeeded = rotate()
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as error:
        raise SystemExit(f"Stopped: {error}") from None

    if not succeeded:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
