"""Two-factor codes, enrollment, sign-in, throttling and removal."""

import base64
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api import auth
from backend.app.database import (
    session_repository, two_factor_repository, user_repository
)
from backend.app.security import two_factor
from backend.app.security.key_wrapping import generate_kek
from backend.app.security.login_limiter import LoginLimiter
from backend.app.security.windows_kek_store import save_protected_kek


PASSWORD = "correct horse battery"


class TestCodes(unittest.TestCase):
    def test_rfc_6238_vectors(self):
        secret = b"12345678901234567890"
        for moment, expected in (
            (59, "287082"), (1111111109, "081804"),
            (1234567890, "005924"), (20000000000, "353130")
        ):
            with self.subTest(moment=moment):
                self.assertEqual(
                    two_factor.code_for_step(secret, moment // 30), expected)

    def test_only_neighbouring_steps_match(self):
        secret = b"12345678901234567890"
        now = 1234567890
        step = now // 30
        for drift, accepted in ((-2, False), (-1, True), (0, True),
                                (1, True), (2, False)):
            code = two_factor.code_for_step(secret, step + drift)
            result = two_factor.matching_step(secret, code, now)
            with self.subTest(drift=drift):
                self.assertEqual(result, step + drift if accepted else None)


class TestTwoFactorRoutes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.db = root / "users.db"
        user_repository.register_user("alice", PASSWORD, self.db)
        save_protected_kek(root, "test-kek", generate_kek())

        patchers = [
            patch.dict("os.environ", {
                "SECUREVAULT_JWT_SECRET": "t" * 48,
                "SECUREVAULT_UPLOAD_KEK_DIR": str(root),
                "SECUREVAULT_UPLOAD_KEK_ID": "test-kek"
            }),
            patch.object(auth, "login_limiter", LoginLimiter())
        ]
        # Point every repository function used by the routes at this database.
        for module, names in (
            (user_repository, ("authenticate_user", "get_user_by_id")),
            (session_repository, ("create_session", "is_session_active")),
            (two_factor_repository, (
                "enable_two_factor", "get_two_factor", "remove_two_factor",
                "save_pending_secret", "use_recovery_code", "use_step"))
        ):
            for name in names:
                patchers.append(patch.object(
                    auth, name, self.on_test_database(getattr(module, name))))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

        # A fixed clock keeps codes predictable.
        self.now = time.time()
        clock = patch.object(
            two_factor.time, "time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)

        app = FastAPI()
        app.include_router(auth.router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def on_test_database(self, function):
        return lambda *values: function(*values, db_path=self.db)

    def sign_in(self, code=None, password=PASSWORD, path="token"):
        return self.client.post(f"/auth/{path}", json={
            "username": "alice", "password": password, "code": code})

    def post(self, path, **body):
        return self.client.post(
            f"/auth/two-factor/{path}", json=body, headers=self.headers)

    def app_code(self):
        return two_factor.code_for_step(self.secret, int(self.now) // 30)

    def enroll(self):
        token = self.sign_in().json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        details = self.post("setup", password=PASSWORD).json()
        self.secret = base64.b32decode(details["secret"])
        self.details = details
        response = self.post("enable", code=self.app_code())
        self.assertEqual(response.status_code, 200, response.text)
        self.now += 30
        return response.json()["recovery_codes"]

    def test_sign_in_needs_a_fresh_code(self):
        self.enroll()
        missing = self.sign_in()
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(missing.headers["x-two-factor"], "required")

        code = self.app_code()
        self.assertEqual(self.sign_in(code).status_code, 200)
        self.assertEqual(self.sign_in(code).status_code, 401)
        self.now += 30
        spaced = self.app_code()
        self.assertEqual(
            self.sign_in(f"{spaced[:3]} {spaced[3:]}").status_code, 200)

    def test_wrong_password_never_mentions_two_factor(self):
        self.enroll()
        response = self.sign_in(self.app_code(), password="wrong")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("x-two-factor", response.headers)

    def test_code_guessing_is_limited_despite_correct_password(self):
        self.enroll()
        wrong = f"{(int(self.app_code()) + 500_000) % 1_000_000:06d}"
        for number in range(5):
            # Password-only requests must not reset the count.
            self.assertEqual(self.sign_in().status_code, 401)
            path = "login" if number % 2 else "token"
            self.assertEqual(self.sign_in(wrong, path=path).status_code, 401)
        self.assertEqual(self.sign_in(self.app_code()).status_code, 429)

    def test_recovery_codes_work_once(self):
        codes = self.enroll()
        self.assertEqual(len(set(codes)), 10)
        self.assertEqual(self.sign_in(codes[0].lower()).status_code, 200)
        self.assertEqual(self.sign_in(codes[0]).status_code, 401)
        status = self.client.get("/auth/two-factor", headers=self.headers)
        self.assertEqual(
            status.json(), {"enabled": True, "recovery_codes_left": 9})

    def test_unfinished_setup_does_not_affect_sign_in(self):
        token = self.sign_in().json()["access_token"]
        self.headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(
            self.post("setup", password="wrong").status_code, 403)
        self.assertEqual(
            self.post("setup", password=PASSWORD).status_code, 200)
        self.assertEqual(self.post("enable", code="abc").status_code, 422)
        self.assertEqual(self.sign_in().status_code, 200)

    def test_enabling_ends_other_sessions_and_blocks_new_setup(self):
        other = {"Authorization":
                 f"Bearer {self.sign_in().json()['access_token']}"}
        self.enroll()
        me = lambda h: self.client.get("/auth/me", headers=h).status_code
        self.assertEqual((me(other), me(self.headers)), (401, 200))
        self.assertEqual(
            self.post("setup", password=PASSWORD).status_code, 409)

    def test_disable_needs_password_and_code(self):
        self.enroll()
        for body in ({"password": PASSWORD},
                     {"password": "wrong", "code": self.app_code()}):
            with self.subTest(body=sorted(body)):
                self.assertEqual(
                    self.post("disable", **body).status_code, 403)
        self.assertEqual(self.post(
            "disable", password=PASSWORD, code=self.app_code()
        ).status_code, 200)
        self.assertEqual(self.sign_in().status_code, 200)

    def test_database_holds_no_usable_secret_or_code(self):
        codes = self.enroll()
        stored = self.db.read_bytes()
        self.assertNotIn(self.secret, stored)
        self.assertNotIn(self.details["secret"].encode(), stored)
        self.assertNotIn(codes[0].replace("-", "").encode(), stored)

    def test_missing_key_fails_closed(self):
        self.enroll()
        with patch.dict(
            "os.environ", {"SECUREVAULT_UPLOAD_KEK_DIR": "missing"}
        ):
            self.assertEqual(self.sign_in(self.app_code()).status_code, 503)


if __name__ == "__main__":
    unittest.main(verbosity=2)
