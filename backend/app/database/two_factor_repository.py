"""Two-factor settings and unused recovery codes."""

import sqlite3
from contextlib import closing

from backend.app.database.db import DATABASE_PATH, initialize_database


def get_two_factor(user_id, db_path=DATABASE_PATH):
    """Return the stored settings, including unfinished setup, or None."""

    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            """
            SELECT key_id, nonce, secret, enabled,
                COALESCE(recovery_key_id, key_id) AS recovery_key_id,
                (SELECT COUNT(*) FROM user_recovery_codes AS c
                 WHERE c.user_id = t.user_id) AS recovery_codes_left
            FROM user_two_factor AS t WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        return dict(row) if row else None


def save_pending_secret(
    user_id, key_id, nonce, secret, db_path=DATABASE_PATH
):
    """Start setup. Returns False if two-factor is already enabled."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        return connection.execute(
            """
            INSERT INTO user_two_factor (user_id, key_id, nonce, secret)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (user_id) DO UPDATE SET
                key_id = excluded.key_id,
                nonce = excluded.nonce,
                secret = excluded.secret,
                recovery_key_id = NULL
            WHERE enabled = 0
            """,
            (user_id, key_id, nonce, secret)
        ).rowcount == 1


def enable_two_factor(
    user_id, nonce, step, code_hashes, session_id, db_path=DATABASE_PATH
):
    """Finish the setup identified by nonce and end all other sessions."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        enabled = connection.execute(
            """
            UPDATE user_two_factor SET enabled = 1, last_step = ?
            WHERE user_id = ? AND nonce = ? AND enabled = 0
            """,
            (step, user_id, nonce)
        ).rowcount == 1

        if enabled:
            connection.execute(
                "DELETE FROM user_recovery_codes WHERE user_id = ?",
                (user_id,)
            )
            connection.executemany(
                "INSERT INTO user_recovery_codes VALUES (?, ?)",
                [(user_id, code_hash) for code_hash in code_hashes]
            )
            connection.execute(
                "DELETE FROM user_sessions WHERE user_id = ? AND id != ?",
                (user_id, session_id)
            )

        return enabled


def use_step(user_id, step, db_path=DATABASE_PATH):
    """Accept each app code once, even for simultaneous requests."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        return connection.execute(
            """
            UPDATE user_two_factor SET last_step = ?
            WHERE user_id = ? AND enabled = 1 AND last_step < ?
            """,
            (step, user_id, step)
        ).rowcount == 1


def use_recovery_code(user_id, code_hash, db_path=DATABASE_PATH):
    with closing(sqlite3.connect(db_path)) as connection, connection:
        return connection.execute(
            """
            DELETE FROM user_recovery_codes
            WHERE user_id = ? AND code_hash = ?
            """,
            (user_id, code_hash)
        ).rowcount == 1


def remove_two_factor(user_id, db_path=DATABASE_PATH):
    """Turn two-factor off. Returns whether it was enabled."""

    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "DELETE FROM user_recovery_codes WHERE user_id = ?", (user_id,)
        )
        row = connection.execute(
            "DELETE FROM user_two_factor WHERE user_id = ? RETURNING enabled",
            (user_id,)
        ).fetchone()

        return row is not None and row[0] == 1
