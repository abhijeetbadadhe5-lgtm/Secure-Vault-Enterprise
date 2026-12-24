"""Time-limited, read-only shares between accounts of this vault."""

import sqlite3
import time
from contextlib import closing

from backend.app.database.db import DATABASE_PATH, initialize_database


ACTIVE = """
    FROM file_shares AS s
    JOIN users AS o ON o.id = s.owner_id
    JOIN users AS r ON r.id = s.recipient_id
    WHERE s.expires_at > ? AND o.disabled = 0
"""


def save_share(
    kind, file_id, owner_id, username, expires_at, db_path=DATABASE_PATH
):
    """Share with an active account; sharing again changes the expiry.

    Returns the share ID, or None if there is no such other account.
    """

    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection, connection:
        row = connection.execute(
            """
            INSERT INTO file_shares
                (kind, file_id, owner_id, recipient_id, expires_at)
            SELECT ?, ?, ?, id, ? FROM users
            WHERE username = ? AND id != ? AND disabled = 0
            ON CONFLICT (kind, file_id, recipient_id)
                DO UPDATE SET expires_at = excluded.expires_at
            RETURNING id
            """,
            (kind, file_id, owner_id, expires_at, username, owner_id)
        ).fetchone()

        return row[0] if row else None


def list_shares(user_id, db_path=DATABASE_PATH):
    """Return the active shares a user gave and received."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        now = int(time.time())
        connection.execute(
            "DELETE FROM file_shares WHERE expires_at <= ?", (now,)
        )

        return [dict(row) for row in connection.execute(
            "SELECT s.*, o.username AS owner, r.username AS recipient "
            + ACTIVE + " AND ? IN (s.owner_id, s.recipient_id) "
            "ORDER BY s.id DESC",
            (now, user_id)
        )]


def get_received_share(share_id, recipient_id, db_path=DATABASE_PATH):
    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT s.*" + ACTIVE + " AND s.id = ? AND s.recipient_id = ?",
            (int(time.time()), share_id, recipient_id)
        ).fetchone()

        return dict(row) if row else None


def remove_share(share_id, user_id, db_path=DATABASE_PATH):
    """End a share, as its owner or its recipient."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        return connection.execute(
            "DELETE FROM file_shares "
            "WHERE id = ? AND ? IN (owner_id, recipient_id)",
            (share_id, user_id)
        ).rowcount == 1


def remove_file_shares(kind, file_id, owner_id, db_path=DATABASE_PATH):
    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "DELETE FROM file_shares "
            "WHERE kind = ? AND file_id = ? AND owner_id = ?",
            (kind, file_id, owner_id)
        )
