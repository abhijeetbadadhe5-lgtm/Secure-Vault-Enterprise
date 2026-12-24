"""Older unkeyed hashes are converted without needing the documents."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app.database.owned_document_repository import (
    create_owned_document,
    get_owned_document
)
from backend.app.database.user_repository import register_user
from backend.app.security.fingerprints import matches, upgrade_fingerprints


class TestFingerprintUpgrade(unittest.TestCase):
    def test_upgrade_purges_old_hash_and_still_matches(self):
        key = "k" * 48
        old_hash = hashlib.sha256(b"content").hexdigest()

        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "vault.db"
            user = register_user("alice", "correct horse battery", db_path)
            document = create_owned_document(
                user, "a.txt", 7, old_hash, db_path)
            self.assertTrue(matches(old_hash, b"content"))

            self.assertEqual(upgrade_fingerprints(db_path, key), 1)
            self.assertEqual(upgrade_fingerprints(db_path, key), 0)

            stored = get_owned_document(document, user, db_path)["sha256"]
            with patch.dict(
                "os.environ", {"SECUREVAULT_FINGERPRINT_KEY": key}
            ):
                self.assertTrue(matches(stored, b"content"))
                self.assertFalse(matches(stored, b"other"))
            self.assertNotIn(old_hash.encode(), db_path.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
