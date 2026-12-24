"""Keyed content fingerprints.

A plain SHA-256 beside an encrypted file lets anyone who copies the database
test guesses about its content. HMAC with a key kept outside the database
prevents that while still detecting mismatched uploads.
"""

import hashlib
import hmac
import os
import sqlite3
from contextlib import closing


KEY_SETTING = "SECUREVAULT_FINGERPRINT_KEY"
PREFIX = "hmac-sha256:"
FINGERPRINT_TABLES = ("documents", "owned_documents", "binary_documents")


class FingerprintKeyMissing(RuntimeError):
    """The fingerprint key is not configured."""


def _keyed(sha256_hex, key):
    digest = hmac.new(
        key.encode("utf-8"), sha256_hex.encode("ascii"), hashlib.sha256
    )
    return PREFIX + digest.hexdigest()


def get_fingerprint_key():
    key = os.environ.get(KEY_SETTING, "")

    if len(key) < 32:
        raise FingerprintKeyMissing(
            f"{KEY_SETTING} is not configured. "
            "Run: python -m backend.setup_vault"
        )

    return key


def fingerprint(content):
    """Return the value stored for new documents."""

    return _keyed(hashlib.sha256(content).hexdigest(), get_fingerprint_key())


def matches(stored, content):
    """Compare content with a keyed or older unkeyed fingerprint."""

    if stored.startswith(PREFIX):
        expected = fingerprint(content)
    else:
        expected = hashlib.sha256(content).hexdigest()

    return hmac.compare_digest(stored, expected)


def upgrade_fingerprints(db_path, key):
    """Convert older unkeyed hashes in place and purge the old values."""

    changed = 0

    with closing(sqlite3.connect(db_path)) as connection:
        with connection:
            existing = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }

            for table in FINGERPRINT_TABLES:
                if table not in existing:
                    continue

                # Table names come from the constant above, never from input.
                rows = connection.execute(
                    f"SELECT id, sha256 FROM {table} "
                    "WHERE sha256 NOT LIKE 'hmac-sha256:%'"
                ).fetchall()

                connection.executemany(
                    f"UPDATE {table} SET sha256 = ? WHERE id = ?",
                    [(_keyed(old, key), row_id) for row_id, old in rows]
                )
                changed += len(rows)

        if changed:
            # Remove the old hashes from unused database pages.
            connection.execute("VACUUM")

    return changed
