
import sqlite3
from contextlib import closing

from backend.app.database.db import (
    DATABASE_PATH,
    initialize_database
)

from backend.app.security.passwords import (
    check_password_policy,
    hash_password,
    verify_password,
    verify_unknown_user
)


def register_user(username, password, db_path=DATABASE_PATH):
    """Register a user and store their password hash."""

    initialize_database(db_path)

    if not username or not username.strip():
        raise ValueError("Username cannot be empty.")

    if not password:
        raise ValueError("Password cannot be empty.")

    check_password_policy(username, password)

    # Hash the password before storing it
    hashed_password = hash_password(password)

    with closing(sqlite3.connect(db_path)) as connection:

        try:
            with connection:

                cursor = connection.execute(
                    """
                    INSERT INTO users
                    (username, password_hash)
                    VALUES (?, ?)
                    """,
                    (username, hashed_password)
                )

                return cursor.lastrowid

        except sqlite3.IntegrityError:
            raise ValueError(
                "Username already exists."
            ) from None


def authenticate_user(
    username,
    password,
    db_path=DATABASE_PATH
):
    """Check the saved account password.

    The result includes the verified hash for create_session.
    Never return it in a response.
    """

    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT id, username, password_hash
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

        if row is None:
            verify_unknown_user(password)
            return None

        if not verify_password(row["password_hash"], password):
            return None

        return {
            "id": row["id"],
            "username": row["username"],
            "password_hash": row["password_hash"]
        }


def change_password(
    user,
    new_password,
    db_path=DATABASE_PATH
):
    """Replace the password of a user returned by authenticate_user.

    Ends every session in the same transaction. Returns the new hash, or
    None if another request changed the password first.
    """

    check_password_policy(user["username"], new_password)

    if verify_password(user["password_hash"], new_password):
        raise ValueError("New password must differ from the current one.")

    new_hash = hash_password(new_password)

    with closing(sqlite3.connect(db_path)) as connection, connection:
        cursor = connection.execute(
            """
            UPDATE users SET password_hash = ?
            WHERE id = ? AND password_hash = ?
            """,
            (new_hash, user["id"], user["password_hash"])
        )

        if cursor.rowcount != 1:
            return None

        connection.execute(
            "DELETE FROM user_sessions WHERE user_id = ?", (user["id"],)
        )

    return new_hash


def list_usernames(db_path=DATABASE_PATH):
    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection:
        return [
            row[0] for row in connection.execute(
                "SELECT username FROM users ORDER BY username"
            )
        ]


def reset_password(username, new_password, db_path=DATABASE_PATH):
    """Replace a forgotten password and end every session of the account.

    Does not check the old password: only for local administration, never
    for an HTTP route. Returns the user ID.
    """

    initialize_database(db_path)
    check_password_policy(username, new_password)
    new_hash = hash_password(new_password)

    with closing(sqlite3.connect(db_path)) as connection, connection:
        row = connection.execute(
            """
            UPDATE users SET password_hash = ?
            WHERE username = ? RETURNING id
            """,
            (new_hash, username)
        ).fetchone()

        if row is None:
            raise ValueError("Account not found.")

        connection.execute(
            "DELETE FROM user_sessions WHERE user_id = ?", (row[0],)
        )

        return row[0]


def get_user_by_id(user_id, db_path=DATABASE_PATH):
    """Retrieve a user without exposing the password hash."""

    initialize_database(db_path)

    with closing(sqlite3.connect(db_path)) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT id, username
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if row is None:
            return None

        return dict(row)
