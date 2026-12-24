"""Login throttling, password policy and unknown-user timing."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api import auth
from backend.app.database import user_repository
from backend.app.database.session_repository import create_session
from backend.app.security.login_limiter import LoginLimiter


GOOD_PASSWORD = "correct horse battery"


class TestLoginLimiter(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.limiter = LoginLimiter(
            max_per_account=3, max_per_client=5,
            window_seconds=60, clock=lambda: self.now
        )

    def test_blocks_then_recovers_after_window(self):
        for _ in range(3):
            self.assertEqual(self.limiter.reserve("ip", "alice"), 0)
        self.assertEqual(self.limiter.reserve("ip", "alice"), 60)
        self.now += 61
        self.assertEqual(self.limiter.reserve("ip", "alice"), 0)

    def test_other_client_is_not_locked_out(self):
        for _ in range(4):
            self.limiter.reserve("attacker", "alice")
        self.assertEqual(self.limiter.reserve("owner", "alice"), 0)

    def test_client_limit_covers_many_usernames(self):
        for number in range(5):
            self.assertEqual(self.limiter.reserve("ip", f"user{number}"), 0)
        self.assertGreater(self.limiter.reserve("ip", "another"), 0)

    def test_successful_logins_never_lock_the_client(self):
        for _ in range(20):
            self.assertEqual(self.limiter.reserve("ip", "alice"), 0)
            self.limiter.succeeded("ip", "alice")


class TestLoginRoutes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = Path(temp.name) / "users.db"
        user_repository.register_user("alice", GOOD_PASSWORD, db_path)

        real = user_repository.authenticate_user
        for patcher in (
            patch.object(auth, "authenticate_user",
                         lambda u, p: real(u, p, db_path)),
            patch.object(auth, "create_session",
                         lambda *values: create_session(*values, db_path)),
            patch.object(auth, "get_two_factor", lambda _: None),
            patch.object(auth, "login_limiter", LoginLimiter()),
            patch.dict("os.environ", {"SECUREVAULT_JWT_SECRET": "t" * 48})
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

        app = FastAPI()
        app.include_router(auth.router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def sign_in(self, password, path="/auth/token"):
        return self.client.post(
            path, json={"username": "alice", "password": password}
        )

    def test_correct_password_signs_in(self):
        self.assertEqual(self.sign_in(GOOD_PASSWORD).status_code, 200)

    def test_guessing_is_blocked_across_both_login_routes(self):
        for number in range(5):
            path = "/auth/login" if number % 2 else "/auth/token"
            self.assertEqual(self.sign_in("wrong", path).status_code, 401)
        blocked = self.sign_in(GOOD_PASSWORD)
        self.assertEqual(blocked.status_code, 429)
        self.assertGreater(int(blocked.headers["retry-after"]), 0)

    def test_unknown_user_still_runs_a_password_check(self):
        with patch.object(
            user_repository, "verify_unknown_user"
        ) as verify:
            response = self.client.post(
                "/auth/token", json={"username": "nobody", "password": "x"}
            )
        self.assertEqual(response.status_code, 401)
        verify.assert_called_once_with("x")


class TestPasswordPolicy(unittest.TestCase):
    def test_weak_passwords_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "users.db"
            for weak in ("1", "elevenchars", "a" * 20, "alice-secret-1"):
                with self.subTest(weak=weak), self.assertRaises(ValueError):
                    user_repository.register_user("alice", weak, db_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
