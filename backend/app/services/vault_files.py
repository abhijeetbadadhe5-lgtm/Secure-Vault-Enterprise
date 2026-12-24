"""One view of text documents and binary files for trash and sharing."""

import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from backend.app.api import vault_binary
from backend.app.database import db as main_database
from backend.app.security.dpapi_document_reader import (
    read_document_with_dpapi
)
from backend.app.security.vault_lifecycle import (
    delete_owned_document_and_ciphertext
)


KINDS = {
    "document": ("owned_documents", "owner_user_id", ""),
    "binary": ("binary_documents", "owner_id", " AND status = 'ready'")
}


def _open(kind):
    path = (
        main_database.DATABASE_PATH if kind == "document"
        else vault_binary.BINARY_DB
    )
    connection = sqlite3.connect(path, timeout=8)
    connection.row_factory = sqlite3.Row
    return closing(connection)


def find_file(kind, owner, file_id, trashed=False):
    """Return an owned file that is (or is not) in the trash, or None."""

    table, owner_column, extra = KINDS[kind]
    state = "IS NOT NULL" if trashed else "IS NULL"

    with _open(kind) as db:
        row = db.execute(
            f"SELECT id, filename, size_bytes FROM {table} "
            f"WHERE id = ? AND {owner_column} = ? "
            f"AND deleted_at {state}{extra}",
            (file_id, owner)
        ).fetchone()

    return dict(row) if row else None


def set_trashed(kind, owner, file_id, trashed):
    """Move a file into or out of the trash. False if there is none."""

    table, owner_column, extra = KINDS[kind]
    state = "IS NULL" if trashed else "IS NOT NULL"
    moved_at = (
        datetime.now(timezone.utc).isoformat(timespec="seconds")
        if trashed else None
    )

    with _open(kind) as db, db:
        return db.execute(
            f"UPDATE {table} SET deleted_at = ? "
            f"WHERE id = ? AND {owner_column} = ? "
            f"AND deleted_at {state}{extra}",
            (moved_at, file_id, owner)
        ).rowcount == 1


def list_trash(owner):
    items = []

    for kind, (table, owner_column, extra) in KINDS.items():
        with _open(kind) as db:
            rows = db.execute(
                f"SELECT id, filename, size_bytes, deleted_at FROM {table} "
                f"WHERE {owner_column} = ? AND deleted_at IS NOT NULL{extra} "
                "ORDER BY deleted_at DESC LIMIT 500",
                (owner,)
            )
            items += [{"kind": kind, **dict(row)} for row in rows]

    return sorted(items, key=lambda item: item["deleted_at"], reverse=True)


def delete_forever(kind, owner, file_id, discard_missing=False):
    """Remove a trashed file and its encrypted content."""

    if find_file(kind, owner, file_id, trashed=True) is None:
        return False

    if kind == "document":
        return delete_owned_document_and_ciphertext(
            document_id=file_id,
            owner_user_id=owner,
            db_path=main_database.DATABASE_PATH,
            storage_dir=os.environ.get("SECUREVAULT_UPLOAD_STORAGE_DIR"),
            discard_missing=discard_missing
        )

    return vault_binary.delete_binary(
        owner=owner, file_id=file_id, discard_missing=discard_missing
    )


def read_file(kind, owner, file_id):
    """Decrypt a file that is not in the trash."""

    if find_file(kind, owner, file_id) is None:
        raise LookupError("File not found")

    if kind == "binary":
        return vault_binary.read_binary(owner=owner, file_id=file_id)[1]

    return read_document_with_dpapi(
        main_database.DATABASE_PATH,
        os.environ["SECUREVAULT_UPLOAD_STORAGE_DIR"],
        os.environ["SECUREVAULT_UPLOAD_KEK_DIR"],
        file_id,
        owner
    )
