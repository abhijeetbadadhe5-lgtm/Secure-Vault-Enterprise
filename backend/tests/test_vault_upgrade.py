"""Malware decisions, and upgrading databases made by older versions."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from backend.app.api import vault_binary
from backend.app.api.vault_binary import initialize_binary_database
from backend.app.api.vault_organizer import initialize_sidecar
from backend.app.database.user_repository import (
    list_accounts, register_user, update_account
)
from backend.app.security import malware_scan
from backend.app.security.history_seal import (
    seal_existing_history, verify_history
)


KEY = "k" * 48


class TestMalwareScan(unittest.TestCase):
    def test_windows_scanner_accepts_clean_content(self):
        # False on computers without an active antivirus, such as CI.
        self.assertIn(
            malware_scan.scan(b"an ordinary note", "note.txt"), (True, False))

    def test_detections_and_failures_are_refused(self):
        # Results are simulated: a real test sample in the source would make
        # antivirus software quarantine this file.
        for result, error in (
            (None, None), (0, None), (1, None), (0x3FFF, None),
            (0x4000, malware_scan.MalwareFound),
            (0x8000, malware_scan.MalwareFound),
            (OSError(), malware_scan.ScanUnavailable)
        ):
            effect = ({"side_effect": result} if isinstance(result, OSError)
                      else {"return_value": result})
            with self.subTest(result=result), patch.object(
                malware_scan, "_scan_result", **effect
            ):
                if error is None:
                    self.assertEqual(
                        malware_scan.scan(b"x", "x.txt"), result is not None)
                else:
                    self.assertRaises(error, malware_scan.scan, b"x", "x.txt")

    def test_only_a_missing_antivirus_lets_unscanned_files_through(self):
        class Library:
            def AmsiScanBuffer(self, *arguments):
                return self.status

        library = Library()
        with patch.object(
            malware_scan, "_open_session", return_value=(library, None)
        ):
            # ctypes returns HRESULT failures as negative numbers.
            library.status = 0x80070015 - 2**32
            self.assertFalse(malware_scan.scan(b"x", "x.txt"))
            library.status = 0x80004005 - 2**32
            with self.assertRaises(malware_scan.ScanUnavailable):
                malware_scan.scan(b"x", "x.txt")

    def test_flagged_binary_is_never_stored(self):
        with patch.object(
            vault_binary, "scan", side_effect=malware_scan.MalwareFound("no")
        ), patch.object(vault_binary, "_open_database") as database:
            with self.assertRaises(ValueError):
                vault_binary.create_binary(
                    owner=1, filename="a.pdf", body=b"%PDF-1.4 x %%EOF")
        database.assert_not_called()


class TestUpgrade(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def run_sql(self, name, *statements):
        with closing(sqlite3.connect(self.root / name)) as db, db:
            for statement in statements:
                db.execute(statement)
        return self.root / name

    def test_first_account_of_an_older_vault_becomes_admin(self):
        path = self.run_sql(
            "users.db",
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL)",
            "INSERT INTO users VALUES (3, 'first', 'x'), (4, 'second', 'x')")
        register_user("third", "correct horse battery", path)
        roles = {a["username"]: a["role"] for a in list_accounts(path)}
        self.assertEqual(
            roles, {"first": "admin", "second": "user", "third": "user"})
        for change in ({"role": "user"}, {"disabled": True}):
            with self.assertRaises(ValueError):
                update_account(3, db_path=path, **change)
        self.assertEqual(
            {a["username"]: a["role"] for a in list_accounts(path)}, roles)

    def test_older_history_is_sealed_once(self):
        path = self.run_sql("events.db")
        initialize_sidecar(path)
        self.run_sql(
            "events.db",
            "INSERT INTO vault_events (owner_user_id, event_type, created_at)"
            " VALUES (1, 'password_changed', 't'), (2, 'share_ended', 't')")
        seal_existing_history(path, KEY)
        with patch.dict(
            "os.environ", {"SECUREVAULT_FINGERPRINT_KEY": KEY}
        ):
            self.assertEqual(verify_history(path), {
                "events": 2, "intact": True, "problem": None})

    def test_older_binary_table_gains_columns(self):
        path = self.run_sql(
            "binary.db",
            "CREATE TABLE binary_documents (id INTEGER PRIMARY KEY, "
            "owner_id INTEGER, status TEXT)")
        for _ in range(2):
            initialize_binary_database(path)
        with closing(sqlite3.connect(path)) as db:
            columns = {row[1] for row in db.execute(
                "PRAGMA table_info(binary_documents)")}
        self.assertLessEqual({"deleted_at", "key_id"}, columns)


if __name__ == "__main__":
    unittest.main(verbosity=2)
