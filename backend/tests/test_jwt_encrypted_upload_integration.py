"""Encrypted upload through real JWT checks, with a disposable vault.

Other test modules reuse this fixture's setUp, token_for and upload.
"""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api import auth
from backend.app.database.migrations import migration_001, migration_002
from backend.app.database.migrations.migration_003 import apply_migration_003
from backend.app.database.owned_document_repository import (
    create_owned_document,
    initialize_owned_documents
)
from backend.app.security.fingerprints import fingerprint
from backend.app.security.jwt_encrypted_upload_integration import (
    create_jwt_encrypted_upload_router
)
from backend.app.security.key_wrapping import generate_kek
from backend.app.security.tokens import create_access_token
from backend.app.security.windows_kek_store import save_protected_kek


USERS = {101: "alice", 102: "bob"}


class TestJWTEncryptedUploadIntegration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)

        self.db_path = root / "vault.db"
        self.storage_dir = root / "encrypted"
        self.key_directory = root / "keys"
        self.storage_dir.mkdir()
        self.key_directory.mkdir()
        self.content = b"fictional document content"

        def find_user(user_id):
            name = USERS.get(user_id)
            return {"id": user_id, "username": name} if name else None

        for patcher in (
            patch.object(auth, "get_user_by_id", find_user),
            patch.object(auth, "is_session_active", lambda *_: True),
            patch.dict("os.environ", {
                "SECUREVAULT_JWT_SECRET": "j" * 48,
                "SECUREVAULT_FINGERPRINT_KEY": "f" * 48
            })
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

        initialize_owned_documents(self.db_path)
        migration_001.run_migration(self.db_path)
        migration_002.run_migration(self.db_path)
        apply_migration_003(self.db_path)

        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.executemany(
                "INSERT INTO users (id, username, password_hash) "
                "VALUES (?, ?, '')",
                USERS.items()
            )

        create_owned_document(
            101, "alice.txt", len(self.content),
            fingerprint(self.content), self.db_path
        )
        save_protected_kek(self.key_directory, "test-kek", generate_kek())

        self.app = FastAPI()
        self.app.include_router(create_jwt_encrypted_upload_router(
            db_path=self.db_path,
            storage_dir=self.storage_dir,
            key_directory=self.key_directory,
            key_id="test-kek"
        ))
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def token_for(self, user_id):
        return create_access_token(user_id, "test-session")

    def upload(self, token=None, content=None, filename="alice.txt"):
        headers = {"Content-Type": "application/octet-stream"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return self.client.post(
            "/documents/1/encrypted-content",
            params={"filename": filename},
            headers=headers,
            content=self.content if content is None else content
        )

    def test_owner_upload_is_stored_encrypted(self):
        response = self.upload(token=self.token_for(101))
        self.assertEqual(response.status_code, 201, response.text)
        (stored,) = self.storage_dir.glob("*.svenc")
        self.assertNotIn(self.content, stored.read_bytes())

    def test_anonymous_and_other_users_are_rejected(self):
        self.assertEqual(self.upload().status_code, 401)
        self.assertEqual(
            self.upload(token=self.token_for(102)).status_code, 404
        )

    def test_content_must_match_the_document_record(self):
        token = self.token_for(101)
        same_size = self.content[::-1]
        for wrong in (same_size, b"longer " + self.content, b"\xff\xfe"):
            with self.subTest(content=wrong):
                self.assertEqual(
                    self.upload(token=token, content=wrong).status_code, 400
                )
        self.assertEqual(list(self.storage_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
