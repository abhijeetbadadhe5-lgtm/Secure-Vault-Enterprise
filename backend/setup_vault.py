"""One-command local setup for SecureVault.

Creates whatever is missing and keeps whatever exists: databases, storage
folders, the DPAPI-protected key, the .env settings and a user account.
Run it again with another --username to add an account.

Usage: python -m backend.setup_vault --username alice
"""

import argparse
import os
import secrets
import sqlite3
import subprocess
from contextlib import closing
from getpass import getpass
from pathlib import Path

from backend.app.api.vault_binary import initialize_binary_database
from backend.app.api.vault_organizer import initialize_sidecar
from backend.app.core.env_file import PROJECT_ROOT, read_env_file
from backend.app.database.migrations import migration_001, migration_002
from backend.app.database.migrations.migration_003 import apply_migration_003
from backend.app.database.owned_document_repository import (
    initialize_owned_documents
)
from backend.app.database.user_repository import register_user
from backend.app.security.encrypted_upload_identity_guard import (
    read_current_process_sid
)
from backend.app.security.fingerprints import upgrade_fingerprints
from backend.app.security.key_wrapping import generate_kek
from backend.app.security.windows_kek_store import (
    get_protected_key_path,
    load_protected_kek,
    save_protected_kek
)


DEFAULT_KEY_ID = "vault-kek-1"
SYSTEM_SID = "S-1-5-18"


def restrict_to_current_user(path, sid):
    """Limit a file or folder to this Windows account and SYSTEM."""

    path = Path(path)
    rights = "(OI)(CI)F" if path.is_dir() else "F"

    subprocess.run(
        [
            "icacls", str(path), "/inheritance:r", "/grant:r",
            f"*{sid}:{rights}", f"*{SYSTEM_SID}:{rights}"
        ],
        check=True,
        capture_output=True
    )


def prepare_databases(data_dir):
    """Create or upgrade the three SQLite databases."""

    main_db = data_dir / "securevault.db"

    initialize_owned_documents(main_db)
    migration_001.run_migration(main_db)
    migration_002.run_migration(main_db)
    apply_migration_003(main_db)

    organizer_db = data_dir / "vault_organization.db"
    organizer_db.touch()
    initialize_sidecar(organizer_db)

    initialize_binary_database(data_dir / "vault_binary.db")

    return main_db


def prepare_storage(runtime_dir, sid):
    """Create private storage folders without touching existing ones."""

    folders = {
        "SECUREVAULT_UPLOAD_STORAGE_DIR": runtime_dir / "encrypted-files",
        "SECUREVAULT_UPLOAD_KEK_DIR": runtime_dir / "protected-keys",
        "SECUREVAULT_BINARY_STORAGE_DIR": runtime_dir / "binary-files"
    }

    for folder in folders.values():
        if not folder.exists():
            folder.mkdir(parents=True)
            restrict_to_current_user(folder, sid)

    return {name: str(folder) for name, folder in folders.items()}


def has_encrypted_documents(data_dir):
    """Tell whether existing files depend on an existing key."""

    queries = (
        ("securevault.db", "SELECT 1 FROM encrypted_document_keys LIMIT 1"),
        ("vault_binary.db", "SELECT 1 FROM binary_documents LIMIT 1")
    )

    for name, query in queries:
        with closing(sqlite3.connect(data_dir / name)) as connection:
            if connection.execute(query).fetchone() is not None:
                return True

    return False


def prepare_key(key_dir, key_id, data_dir):
    """Create the first key, or prove that the existing one still opens."""

    if get_protected_key_path(key_dir, key_id).exists():
        load_protected_kek(key_dir, key_id)
        return

    if has_encrypted_documents(data_dir):
        raise RuntimeError(
            "Encrypted documents exist but their key file is missing. "
            "Restore the key file; a new key cannot open them."
        )

    save_protected_kek(key_dir, key_id, generate_kek())


def write_settings(env_path, settings, sid):
    """Append missing settings; never change a value already present."""

    existing = read_env_file(env_path)
    missing = {k: v for k, v in settings.items() if k not in existing}

    if missing:
        is_new = not env_path.exists()

        if is_new:
            env_path.touch()
            restrict_to_current_user(env_path, sid)
            text = "# Local SecureVault settings. Never commit or share.\n"
        else:
            current = env_path.read_text(encoding="utf-8")
            text = "" if not current or current.endswith("\n") else "\n"

        text += "".join(f"{k}={v}\n" for k, v in missing.items())

        with env_path.open("a", encoding="utf-8") as file:
            file.write(text)

    return {**settings, **existing}


def prepare_vault(root=PROJECT_ROOT):
    """Prepare everything except user accounts. Safe to run repeatedly."""

    root = Path(root)
    data_dir = root / "backend" / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    sid = read_current_process_sid()
    main_db = prepare_databases(data_dir)

    settings = write_settings(
        root / ".env",
        {
            "SECUREVAULT_JWT_SECRET": secrets.token_urlsafe(48),
            "SECUREVAULT_FINGERPRINT_KEY": secrets.token_urlsafe(48),
            "SECUREVAULT_ENABLE_ENCRYPTED_UPLOAD": "1",
            "SECUREVAULT_UPLOAD_DB_PATH": str(main_db),
            **prepare_storage(root / "runtime", sid),
            "SECUREVAULT_UPLOAD_KEK_ID": DEFAULT_KEY_ID,
            "SECUREVAULT_UPLOAD_WINDOWS_SID": sid
        },
        sid
    )

    prepare_key(
        Path(settings["SECUREVAULT_UPLOAD_KEK_DIR"]),
        settings["SECUREVAULT_UPLOAD_KEK_ID"],
        data_dir
    )

    for database in (main_db, data_dir / "vault_binary.db"):
        upgrade_fingerprints(
            database, settings["SECUREVAULT_FINGERPRINT_KEY"]
        )

    return main_db, settings


def read_new_password():
    """Prompt twice, or use SECUREVAULT_NEW_PASSWORD for automation."""

    password = os.environ.get("SECUREVAULT_NEW_PASSWORD")

    if password is None:
        password = getpass("New password: ")

        if getpass("Repeat password: ") != password:
            raise ValueError("Passwords do not match.")

    return password


def main():
    parser = argparse.ArgumentParser(description="Set up SecureVault locally")
    parser.add_argument("--username", help="account to create")
    options = parser.parse_args()

    try:
        main_db, _ = prepare_vault()
        print("Databases, storage, protected key and .env are ready.")

        username = options.username or input("Username to create: ")
        register_user(username.strip(), read_new_password(), main_db)
        print(f"Account '{username.strip()}' created.")

    except (ValueError, RuntimeError) as error:
        raise SystemExit(f"Setup stopped: {error}") from None

    print("Start the app with: python -m backend.run")
    print(
        "The key only opens for this Windows account on this computer. "
        "If the account is lost, encrypted files cannot be recovered."
    )


if __name__ == "__main__":
    main()
