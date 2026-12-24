"""Session rules that are hard to reach through HTTP."""

import tempfile
import unittest
from pathlib import Path

from backend.app.database import session_repository as sessions
from backend.app.database import user_repository as users


class TestSessions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "vault.db"
        users.register_user("alice", "correct horse battery", self.db)
        self.user = users.authenticate_user(
            "alice", "correct horse battery", self.db)

    def start(self, lifetime=60):
        return sessions.create_session(
            self.user["id"], self.user["password_hash"], lifetime, self.db)

    def test_expired_or_foreign_sessions_are_inactive(self):
        active, expired = self.start(), self.start(lifetime=0)
        user_id = self.user["id"]
        self.assertTrue(
            sessions.is_session_active(active, user_id, self.db))
        self.assertFalse(
            sessions.is_session_active(active, user_id + 1, self.db))
        self.assertFalse(
            sessions.is_session_active(expired, user_id, self.db))

    def test_login_racing_a_password_change_gets_no_session(self):
        self.assertIsNotNone(users.change_password(
            self.user, "different horse battery", self.db))
        self.assertIsNone(self.start())
        self.assertIsNone(users.change_password(
            self.user, "third horse battery", self.db))


if __name__ == "__main__":
    unittest.main(verbosity=2)
