"""Server-side sign-in sessions, so an access token can be ended early."""

import secrets
import sqlite3
import time
from contextlib import closing

from backend.app.database.db import DATABASE_PATH, initialize_database


def create_session(
    user_id,
    password_hash,
    lifetime_seconds,
    db_path=DATABASE_PATH
):
    """Start a session, or return None if the password has just changed.

    password_hash is the value that was verified. Checking it again here
    stops an old password from opening a session during a change.
    """

    initialize_database(db_path)
    session_id = secrets.token_urlsafe(24)
    now = int(time.time())

    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "DELETE FROM user_sessions WHERE expires_at <= ?", (now,)
        )
        cursor = connection.execute(
            """
            INSERT INTO user_sessions (id, user_id, expires_at, started_at)
            SELECT ?, id, ?, ? FROM users
            WHERE id = ? AND password_hash = ? AND disabled = 0
            """,
            (session_id, now + lifetime_seconds, now, user_id, password_hash)
        )

        return session_id if cursor.rowcount == 1 else None


def is_session_active(session_id, user_id, db_path=DATABASE_PATH):
    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection:
        return connection.execute(
            """
            SELECT 1 FROM user_sessions
            WHERE id = ? AND user_id = ? AND expires_at > ?
            """,
            (session_id, user_id, int(time.time()))
        ).fetchone() is not None


def renew_session(
    session_id,
    user_id,
    lifetime_seconds,
    max_age_seconds,
    db_path=DATABASE_PATH
):
    """Extend an active session, but never beyond its maximum age."""

    now = int(time.time())

    with closing(sqlite3.connect(db_path)) as connection, connection:
        return connection.execute(
            """
            UPDATE user_sessions SET expires_at = ?
            WHERE id = ? AND user_id = ? AND expires_at > ?
              AND started_at + ? >= ?
            """,
            (now + lifetime_seconds, session_id, user_id, now,
             max_age_seconds, now + lifetime_seconds)
        ).rowcount == 1


def end_session(session_id, user_id, db_path=DATABASE_PATH):
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "DELETE FROM user_sessions WHERE id = ? AND user_id = ?",
            (session_id, user_id)
        )


def end_all_sessions(user_id, db_path=DATABASE_PATH):
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "DELETE FROM user_sessions WHERE user_id = ?", (user_id,)
        )
