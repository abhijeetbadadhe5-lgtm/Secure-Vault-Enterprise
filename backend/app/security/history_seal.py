"""Tamper-evident activity history.

Every event carries an HMAC over its content and the previous event's HMAC,
and a sealed head records the last event. Editing, removing, reordering or
truncating events in the database breaks the chain. Someone who can also read
the vault's .env key, or who restores an older copy of the whole database,
is outside what this can detect.
"""

import hashlib
import hmac
import json
import sqlite3
from contextlib import closing

from backend.app.security.fingerprints import get_fingerprint_key


COLUMNS = "id, owner_user_id, document_id, event_type, created_at"


def _derive(fingerprint_key):
    return hmac.new(
        fingerprint_key.encode("utf-8"),
        b"securevault-history-v1", hashlib.sha256
    ).digest()


def _mac(key, *parts):
    message = json.dumps(parts, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _save_head(key, db, last_id, last_mac):
    db.execute(
        "INSERT OR REPLACE INTO vault_history_head VALUES (1, ?, ?)",
        (last_id, _mac(key, "head", last_id, last_mac))
    )


def append_event(db, owner, document, event, created_at):
    """Add a sealed event inside the caller's IMMEDIATE transaction."""

    key = _derive(get_fingerprint_key())
    last = db.execute(
        "SELECT mac FROM vault_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    cursor = db.execute(
        """
        INSERT INTO vault_events
            (owner_user_id, document_id, event_type, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (owner, document, event, created_at)
    )
    event_id = cursor.lastrowid
    mac = _mac(
        key, last[0] if last else "",
        event_id, owner, document, event, created_at
    )
    db.execute(
        "UPDATE vault_events SET mac = ? WHERE id = ?", (mac, event_id)
    )
    _save_head(key, db, event_id, mac)


def seal_existing_history(path, fingerprint_key):
    """Upgrade an older history once. Later runs never re-seal anything."""

    key = _derive(fingerprint_key)

    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.execute("BEGIN IMMEDIATE")

        try:
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'vault_history_head'"
            ).fetchone() is None:
                db.execute("ALTER TABLE vault_events ADD COLUMN mac TEXT")
                db.execute(
                    """
                    CREATE TABLE vault_history_head (
                        id INTEGER PRIMARY KEY CHECK(id = 1),
                        last_event_id INTEGER NOT NULL,
                        mac TEXT NOT NULL
                    )
                    """
                )
                last_id, previous = 0, ""

                for row in db.execute(
                    f"SELECT {COLUMNS} FROM vault_events ORDER BY id"
                ).fetchall():
                    last_id, previous = row[0], _mac(key, previous, *row)
                    db.execute(
                        "UPDATE vault_events SET mac = ? WHERE id = ?",
                        (previous, last_id)
                    )

                _save_head(key, db, last_id, previous)

            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise


def verify_history(path):
    """Return the event count and the first problem found, if any."""

    key = _derive(get_fingerprint_key())

    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        rows = db.execute(
            f"SELECT {COLUMNS}, mac FROM vault_events ORDER BY id"
        ).fetchall()
        head = db.execute(
            "SELECT last_event_id, mac FROM vault_history_head"
        ).fetchone()

    last_id, previous = 0, ""

    for *row, mac in rows:
        expected = _mac(key, previous, *row)

        if not hmac.compare_digest(expected, str(mac)):
            return {
                "events": len(rows), "intact": False,
                "problem": f"The history was changed at or before event {row[0]}"
            }

        last_id, previous = row[0], mac

    intact = head is not None and head[0] == last_id and hmac.compare_digest(
        str(head[1]), _mac(key, "head", last_id, previous)
    )

    return {
        "events": len(rows), "intact": intact,
        "problem": None if intact else "The newest events were removed"
    }
