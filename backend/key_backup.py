"""Back up and restore the vault's encryption keys.

python -m backend.key_backup export D:\\vault-keys.svbackup
python -m backend.key_backup restore D:\\vault-keys.svbackup
python -m backend.key_backup check

The backup contains keys only. Copy backend/data, runtime/encrypted-files and
runtime/binary-files separately, while the app is stopped.
"""

import argparse
import os
import sqlite3
from contextlib import closing
from getpass import getpass
from pathlib import Path

from backend.app.api import vault_binary
from backend.app.core.env_file import (
    ENV_PATH,
    PROJECT_ROOT,
    load_env_file
)
from backend.app.security.dpapi_document_reader import (
    read_document_with_dpapi
)
from backend.app.security.fingerprints import get_fingerprint_key
from backend.app.security.key_backup import (
    MAX_BACKUP_BYTES,
    KeyBackupError,
    check_passphrase,
    create_backup,
    open_backup
)
from backend.app.security.windows_kek_store import load_protected_kek
from backend.setup_vault import prepare_vault


def read_passphrase(confirm):
    """Prompt, or use SECUREVAULT_BACKUP_PASSPHRASE for automation."""

    passphrase = os.environ.get("SECUREVAULT_BACKUP_PASSPHRASE")

    if passphrase is None:
        passphrase = getpass("Backup passphrase: ")

        if confirm and getpass("Repeat passphrase: ") != passphrase:
            raise KeyBackupError("Passphrases do not match.")

    return passphrase


def require_setup():
    if not ENV_PATH.is_file():
        raise RuntimeError(
            "This vault is not set up. Run backend.setup_vault, or restore "
            "a key backup."
        )

    load_env_file()


def export_keys(target):
    require_setup()

    target = Path(target).resolve()

    if target.is_relative_to(PROJECT_ROOT):
        raise KeyBackupError(
            "Save the backup outside the project folder, ideally on "
            "another drive."
        )

    if target.exists():
        raise KeyBackupError("That file already exists. Choose a new name.")

    if not target.parent.is_dir():
        raise KeyBackupError("The destination folder does not exist.")

    key_dir = Path(os.environ["SECUREVAULT_UPLOAD_KEK_DIR"])
    keks = {
        file.stem: load_protected_kek(key_dir, file.stem)["kek"]
        for file in key_dir.glob("*.dpapi")
    }

    passphrase = read_passphrase(confirm=True)
    check_passphrase(passphrase)
    blob = create_backup(
        keks, os.environ["SECUREVAULT_UPLOAD_KEK_ID"],
        get_fingerprint_key(), passphrase
    )

    with target.open("xb") as file:
        file.write(blob)
        file.flush()
        os.fsync(file.fileno())

    # Prove that the file on disk opens before reporting success.
    if open_backup(target.read_bytes(), passphrase)["keks"] != keks:
        raise KeyBackupError("The written backup failed verification.")

    print(f"Backed up {len(keks)} key(s) to {target}")
    print(
        "Keep the passphrase somewhere else. Without it this backup is "
        "useless; anyone holding both can decrypt your files."
    )


def restore_keys(source):
    with Path(source).open("rb") as file:
        blob = file.read(MAX_BACKUP_BYTES + 1)

    backup = open_backup(blob, read_passphrase(confirm=False))
    prepare_vault(backup=backup)
    load_env_file()

    print(f"Restored {len(backup['keks'])} key(s) for this Windows account.")
    return check_documents()


def _rows(database, query):
    with closing(sqlite3.connect(database)) as connection:
        return connection.execute(query).fetchall()


def check_documents():
    """Decrypt every stored file and report the ones that do not open."""

    main_db = Path(os.environ["SECUREVAULT_UPLOAD_DB_PATH"])
    failed = []

    documents = _rows(
        main_db,
        "SELECT d.id, d.owner_user_id FROM owned_documents d "
        "JOIN encrypted_document_keys k ON k.document_id = d.id"
    )

    for document_id, owner_id in documents:
        try:
            read_document_with_dpapi(
                main_db,
                os.environ["SECUREVAULT_UPLOAD_STORAGE_DIR"],
                os.environ["SECUREVAULT_UPLOAD_KEK_DIR"],
                document_id,
                owner_id
            )
        except Exception:
            failed.append(f"document {document_id}")

    binaries = _rows(
        vault_binary.BINARY_DB,
        "SELECT id, owner_id FROM binary_documents WHERE status = 'ready'"
    )

    for file_id, owner_id in binaries:
        try:
            vault_binary.read_binary(owner=owner_id, file_id=file_id)
        except Exception:
            failed.append(f"binary file {file_id}")

    total = len(documents) + len(binaries)
    print(f"{total - len(failed)} of {total} encrypted files open correctly.")

    for name in failed:
        print(f"  Cannot open {name}")

    return not failed


def main():
    parser = argparse.ArgumentParser(description="Back up vault keys")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("export").add_argument("file")
    commands.add_parser("restore").add_argument("file")
    commands.add_parser("check")
    options = parser.parse_args()

    try:
        if options.command == "export":
            export_keys(options.file)
            succeeded = True
        elif options.command == "restore":
            succeeded = restore_keys(options.file)
        else:
            require_setup()
            succeeded = check_documents()

    except (ValueError, RuntimeError, OSError) as error:
        raise SystemExit(f"Stopped: {error}") from None

    if not succeeded:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
