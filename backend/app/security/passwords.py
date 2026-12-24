
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerificationError,
    InvalidHashError
)


password_hasher = PasswordHasher()

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024

# Verified when a username is unknown, so the response takes as long
# as it does for a real account.
_UNKNOWN_USER_HASH = password_hasher.hash("unknown-user-placeholder")


def check_password_policy(username: str, password: str) -> None:
    """Reject passwords that are too short, too long or trivial."""

    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must contain {MIN_PASSWORD_LENGTH} to "
            f"{MAX_PASSWORD_LENGTH} characters."
        )

    if len(set(password)) < 5:
        raise ValueError("Password repeats too few characters.")

    name = username.strip().lower()

    if len(name) >= 3 and name in password.lower():
        raise ValueError("Password must not contain the username.")


def verify_unknown_user(password: str) -> None:
    """Spend the same time as a real password check."""

    verify_password(_UNKNOWN_USER_HASH, password)


def hash_password(password: str) -> str:
    """Create an Argon2id password hash."""

    return password_hasher.hash(password)


def verify_password(
    stored_hash: str,
    password: str
) -> bool:
    """Check whether the password is correct."""

    try:
        return password_hasher.verify(
            stored_hash,
            password
        )

    except (VerificationError, InvalidHashError):
        return False
