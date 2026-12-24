"""Follow the README on a disposable copy: set up, start, use over HTTP."""

import base64
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

import httpx

from backend.app.security import two_factor


PROJECT = Path(__file__).resolve().parents[2]
PASSWORD = "correct horse battery"
BINARY = {"Content-Type": "application/octet-stream"}


def free_port():
    with closing(socket.socket()) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)

        for folder in ("backend", "frontend"):
            shutil.copytree(
                PROJECT / folder, cls.root / folder,
                ignore=shutil.ignore_patterns("data", "tests", "__pycache__")
            )

        cls.env = {
            name: value for name, value in os.environ.items()
            if not name.startswith("SECUREVAULT_")
        }
        cls.env["SECUREVAULT_NEW_PASSWORD"] = PASSWORD

        for username in ("alice", "bob"):
            cls.setup_vault(username).check_returncode()

        port = free_port()
        server = subprocess.Popen(
            [sys.executable, "-m", "backend.run", "--port", str(port)],
            cwd=cls.root, env=cls.env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        cls.addClassCleanup(server.wait)
        cls.addClassCleanup(server.terminate)

        cls.http = httpx.Client(
            base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=20
        )
        cls.addClassCleanup(cls.http.close)

        deadline = time.monotonic() + 30
        while True:
            try:
                cls.http.get("/health").raise_for_status()
                break
            except httpx.TransportError:
                if time.monotonic() > deadline or server.poll() is not None:
                    raise
                time.sleep(0.1)

        cls.alice, cls.bob = (cls.sign_in(n) for n in ("alice", "bob"))

    @classmethod
    def setup_vault(cls, username):
        return subprocess.run(
            [sys.executable, "-m", "backend.setup_vault",
             "--username", username],
            cwd=cls.root, env=cls.env, capture_output=True, text=True,
            timeout=60
        )

    @classmethod
    def sign_in(cls, username):
        response = cls.http.post(
            "/auth/token", json={"username": username, "password": PASSWORD}
        )
        response.raise_for_status()
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def create(self, filename="note.txt", content="hello"):
        return self.http.post(
            "/documents/private", headers=self.alice,
            json={"filename": filename, "content": content}
        )

    def upload_text(self, filename, content):
        document_id = self.create(filename, content).json()["id"]
        response = self.http.post(
            f"/documents/{document_id}/encrypted-content",
            params={"filename": filename}, headers=self.alice | BINARY,
            content=content.encode()
        )
        self.assertEqual(response.status_code, 201, response.text)
        return document_id

    def database(self):
        return closing(
            sqlite3.connect(self.root / "backend/data/securevault.db")
        )

    def test_text_round_trip_above_the_old_limit(self):
        content = "a" * 200_000
        document_id = self.upload_text("large.txt", content)
        url = f"/documents/{document_id}/encrypted-content"
        self.assertEqual(
            self.http.get(url, headers=self.alice).text, content
        )
        self.assertEqual(
            self.http.get(url, headers=self.bob).status_code, 404
        )

    def test_binary_round_trip_and_activity(self):
        content = b"%PDF-1.4 sample %%EOF"
        response = self.http.post(
            "/vault/binary/files", params={"filename": "a.pdf"},
            headers=self.alice | BINARY, content=content
        )
        self.assertEqual(response.status_code, 201, response.text)
        url = f"/vault/binary/files/{response.json()['id']}"
        self.assertEqual(self.http.get(
            f"{url}/download", headers=self.alice).content, content)
        self.assertEqual(self.http.get(
            f"{url}/download", headers=self.bob).status_code, 404)
        self.assertEqual(
            self.http.delete(url, headers=self.alice).status_code, 200)

        events = self.http.get(
            "/vault/organize/activity", headers=self.alice).json()["events"]
        self.assertLessEqual(
            {"binary_uploaded", "binary_downloaded", "binary_deleted"},
            {event["event_type"] for event in events}
        )

    def test_folders_tags_and_favorites(self):
        document_id = self.create().json()["id"]
        saved = {"folder": "Work", "tags": ["tax"], "favorite": True}
        response = self.http.put(
            f"/vault/organize/documents/{document_id}",
            headers=self.alice, json=saved
        )
        self.assertEqual(response.status_code, 200, response.text)
        items = self.http.get(
            "/vault/organize/snapshot", headers=self.alice).json()["items"]
        self.assertLessEqual(saved.items(), items[str(document_id)].items())

    def test_database_holds_no_guessable_hash(self):
        import hashlib

        document_id = self.create(content="Salary: 50000").json()["id"]
        with self.database() as db:
            (stored,) = db.execute(
                "SELECT sha256 FROM owned_documents WHERE id = ?",
                (document_id,)
            ).fetchone()
        self.assertTrue(stored.startswith("hmac-sha256:"))
        self.assertNotIn(
            hashlib.sha256(b"Salary: 50000").hexdigest(), stored)

    def test_missing_ciphertext_needs_confirmation(self):
        document_id = self.upload_text("lost.txt", "x")
        with self.database() as db:
            (storage_id,) = db.execute(
                "SELECT storage_id FROM encrypted_document_keys "
                "WHERE document_id = ?", (document_id,)
            ).fetchone()
        (self.root / f"runtime/encrypted-files/{storage_id}.svenc").unlink()

        url = f"/documents/private/{document_id}"
        self.assertEqual(
            self.http.delete(url, headers=self.alice).status_code, 409)
        self.assertEqual(self.http.delete(
            url, headers=self.alice, params={"discard_missing": True}
        ).status_code, 200)

    def test_bad_input_is_a_client_error(self):
        huge = 10**30
        for path in (
            f"/documents/private/{huge}",
            f"/documents/{huge}/encrypted-content",
            f"/documents/private?offset={huge}",
            f"/vault/binary/files?offset={huge}",
            f"/vault/binary/files/{huge}/download"
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.http.get(path, headers=self.alice).status_code, 422)

        for name in ("../../evil.exe", "a\r\nb.txt", "   ", "CON.txt",
                     "safe\u202etxt.exe"):
            with self.subTest(name=name):
                self.assertEqual(self.create(filename=name).status_code, 422)

        for body in (
            b'{"filename":"s.txt","content":"\\ud800"}',
            b'{"filename":"\\ud800","content":""}'
        ):
            with self.subTest(body=body):
                self.assertEqual(self.http.post(
                    "/documents/private", content=body,
                    headers=self.alice | {"Content-Type": "application/json"}
                ).status_code, 422)

    def test_validation_errors_do_not_echo_passwords(self):
        secret = "do-not-echo" * 200
        response = self.http.post(
            "/auth/token", json={"username": "alice", "password": secret})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("do-not-echo", response.text)

    def test_foreign_host_and_response_headers(self):
        self.assertEqual(self.http.get(
            "/vault", headers={"Host": "evil.example"}).status_code, 400)
        response = self.http.get("/documents/private", headers=self.alice)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(
            response.headers["x-content-type-options"], "nosniff")

    def me(self, headers):
        return self.http.get("/auth/me", headers=headers).status_code

    def add_account(self, username):
        self.setup_vault(username).check_returncode()
        return self.sign_in(username), self.sign_in(username)

    def test_logout_ends_only_that_session(self):
        first, second = self.add_account("carol")
        self.assertEqual(
            self.http.post("/auth/logout", headers=first).status_code, 204)
        self.assertEqual((self.me(first), self.me(second)), (401, 200))
        self.assertEqual(self.http.get(
            "/documents/private", headers=first).status_code, 401)

    def test_logout_everywhere_leaves_other_users_signed_in(self):
        first, second = self.add_account("dave")
        self.assertEqual(self.http.post(
            "/auth/logout-all", headers=first).status_code, 204)
        self.assertEqual((self.me(first), self.me(second)), (401, 401))
        self.assertEqual(self.me(self.alice), 200)

    def test_password_change_ends_old_sessions(self):
        first, second = self.add_account("erin")
        new_password = "different horse battery"

        def change(current, new):
            return self.http.post("/auth/password", headers=first, json={
                "current_password": current, "new_password": new})

        self.assertEqual(change("wrong", new_password).status_code, 403)
        for refused in ("short", PASSWORD, "erin has a password"):
            with self.subTest(new=refused):
                self.assertEqual(change(PASSWORD, refused).status_code, 422)
        self.assertEqual(self.me(second), 200)

        response = change(PASSWORD, new_password)
        self.assertEqual(response.status_code, 200, response.text)
        fresh = {"Authorization": f"Bearer {response.json()['access_token']}"}
        self.assertEqual(
            (self.me(first), self.me(second), self.me(fresh)),
            (401, 401, 200))

        for password, expected in ((PASSWORD, 401), (new_password, 200)):
            self.assertEqual(self.http.post("/auth/token", json={
                "username": "erin", "password": password
            }).status_code, expected)

        events = self.http.get(
            "/vault/organize/activity", headers=fresh).json()["events"]
        self.assertIn(
            "password_changed", [event["event_type"] for event in events])

    def reset_password(self, username, password, *options):
        return subprocess.run(
            [sys.executable, "-m", "backend.reset_password",
             "--username", username, *options],
            cwd=self.root,
            env=self.env | {"SECUREVAULT_NEW_PASSWORD": password},
            capture_output=True, text=True, timeout=60
        )

    def test_password_reset_keeps_files_and_ends_sessions(self):
        old_session, _ = self.add_account("frank")
        content = b"%PDF-1.4 frank %%EOF"
        file_id = self.http.post(
            "/vault/binary/files", params={"filename": "f.pdf"},
            headers=old_session | BINARY, content=content
        ).json()["id"]
        new_password = "another horse battery"

        weak = self.reset_password("frank", "short")
        self.assertNotEqual(weak.returncode, 0)
        self.assertEqual(self.me(old_session), 200)

        result = self.reset_password("frank", new_password)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(new_password, result.stdout + result.stderr)
        self.assertEqual(self.me(old_session), 401)
        self.assertEqual(self.me(self.alice), 200)

        for password, expected in ((PASSWORD, 401), (new_password, 200)):
            response = self.http.post("/auth/token", json={
                "username": "frank", "password": password})
            self.assertEqual(response.status_code, expected)

        fresh = {"Authorization": f"Bearer {response.json()['access_token']}"}
        self.assertEqual(self.http.get(
            f"/vault/binary/files/{file_id}/download", headers=fresh
        ).content, content)
        events = self.http.get(
            "/vault/organize/activity", headers=fresh).json()["events"]
        self.assertIn(
            "password_reset", [event["event_type"] for event in events])

    def test_lost_phone_can_be_recovered_on_the_host(self):
        session, _ = self.add_account("grace")
        setup = self.http.post(
            "/auth/two-factor/setup", headers=session,
            json={"password": PASSWORD}).json()
        code = two_factor.code_for_step(
            base64.b32decode(setup["secret"]), int(time.time()) // 30)
        self.assertEqual(self.http.post(
            "/auth/two-factor/enable", headers=session, json={"code": code}
        ).status_code, 200)

        def password_only(password):
            return self.http.post("/auth/token", json={
                "username": "grace", "password": password}).status_code

        first, second = "another horse battery", "one more horse battery"
        kept = self.reset_password("grace", first)
        self.assertIn("still on", kept.stdout)
        self.assertEqual(password_only(first), 401)

        removed = self.reset_password(
            "grace", second, "--remove-two-factor")
        self.assertIn("now off", removed.stdout)
        self.assertEqual(password_only(second), 200)

    def test_password_reset_for_unknown_account_lists_accounts(self):
        result = self.reset_password("nobody", "another horse battery")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("alice", result.stderr)

    def test_account_actions_need_a_session(self):
        for path in ("logout", "logout-all", "password"):
            with self.subTest(path=path):
                self.assertEqual(self.http.post(
                    f"/auth/{path}", json={}).status_code, 401)

    def test_setup_again_keeps_settings_key_and_data(self):
        files = [self.root / ".env",
                 *(self.root / "runtime/protected-keys").iterdir()]
        before = [file.read_bytes() for file in files]
        result = self.setup_vault("alice")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertEqual([file.read_bytes() for file in files], before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
