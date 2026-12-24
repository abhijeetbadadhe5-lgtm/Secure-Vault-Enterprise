

import sqlite3
from pathlib import Path
from contextlib import closing


BACKEND_DIR = Path(__file__).resolve().parents[2]

DATABASE_PATH = BACKEND_DIR / "data" / "securevault.db"


def add_missing_column(connection, table, column, declaration):
    """Upgrade an older table in place. Returns whether it was changed."""

    columns = {
        row[1] for row in connection.execute(f"PRAGMA table_info({table})")
    }

    if column in columns:
        return False

    try:
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {declaration}"
        )
    except sqlite3.OperationalError as error:
        # Another process added it between the check and the change.
        if "duplicate column" not in str(error):
            raise
        return False

    return True


def initialize_database(db_path=DATABASE_PATH):
    """Create the document database and table."""

    db_path = Path(db_path)

    db_path.parent.mkdir(parents=True, exist_ok=True)

    # closing() ensures the connection is closed
    with closing(sqlite3.connect(db_path)) as connection:

        with connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL
                        CHECK(size_bytes >= 0),
                    sha256 TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    expires_at INTEGER NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS user_two_factor (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id),
                    key_id TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    secret BLOB NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 0
                        CHECK(enabled IN (0, 1)),
                    last_step INTEGER NOT NULL DEFAULT 0
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS user_recovery_codes (
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    code_hash TEXT NOT NULL,
                    PRIMARY KEY (user_id, code_hash)
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS file_shares (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL CHECK(kind IN ('document', 'binary')),
                    file_id INTEGER NOT NULL,
                    owner_id INTEGER NOT NULL REFERENCES users(id),
                    recipient_id INTEGER NOT NULL REFERENCES users(id),
                    expires_at INTEGER NOT NULL,
                    UNIQUE (kind, file_id, recipient_id)
                )
            """)

            add_missing_column(
                connection, "users", "disabled", "INTEGER NOT NULL DEFAULT 0"
            )
            add_missing_column(
                connection, "user_sessions", "started_at",
                "INTEGER NOT NULL DEFAULT 0"
            )
            add_missing_column(
                connection, "user_two_factor", "recovery_key_id", "TEXT"
            )

            if add_missing_column(
                connection, "users", "role", "TEXT NOT NULL DEFAULT 'user'"
            ):
                # The first account was created by whoever set up the vault.
                connection.execute(
                    "UPDATE users SET role = 'admin' "
                    "WHERE id = (SELECT MIN(id) FROM users)"
                )
