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
from unittest.mock import patch

import httpx

from backend.app.core.env_file import read_env_file
from backend.app.security import two_factor
from backend.app.security.history_seal import (
    seal_existing_history,
    verify_history
)


PROJECT = Path(__file__).resolve().parents[2]
PASSWORD = "correct horse battery"
BINARY = {"Content-Type": "application/octet-stream"}


def free_port():
    with closing(socket.socket()) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def remove_folder(path):
    """Delete a folder, waiting for the stopped server to let go of it."""

    deadline = time.monotonic() + 15

    while True:
        try:
            return shutil.rmtree(path)
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


class TestEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp())
        cls.addClassCleanup(remove_folder, cls.root)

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
            {"binary_uploaded", "binary_downloaded", "binary_trashed"},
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

        self.assertEqual(self.http.delete(
            f"/documents/private/{document_id}", headers=self.alice
        ).status_code, 200)
        url = f"/vault/trash/document/{document_id}"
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

    def upload_binary(self, headers, name="a.pdf"):
        content = f"%PDF-1.4 {name} %%EOF".encode()
        response = self.http.post(
            "/vault/binary/files", params={"filename": name},
            headers=headers | BINARY, content=content)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"], content

    def events(self, headers):
        return [event["event_type"] for event in self.http.get(
            "/vault/organize/activity?limit=100", headers=headers
        ).json()["events"]]

    def run_module(self, name):
        return subprocess.run(
            [sys.executable, "-m", name], cwd=self.root, env=self.env,
            capture_output=True, text=True, timeout=60)

    def test_trash_restore_and_permanent_delete(self):
        text_id = self.upload_text("bin.txt", "keep me")
        file_id, content = self.upload_binary(self.alice, "bin.pdf")
        cases = (
            ("document", text_id, f"/documents/private/{text_id}",
             f"/documents/{text_id}/encrypted-content", b"keep me"),
            ("binary", file_id, f"/vault/binary/files/{file_id}",
             f"/vault/binary/files/{file_id}/download", content)
        )
        for kind, item, remove, read, expected in cases:
            with self.subTest(kind=kind):
                trash = f"/vault/trash/{kind}/{item}"
                get = lambda url, who=self.alice: self.http.get(
                    url, headers=who)
                # Permanent deletion only works from the trash.
                self.assertEqual(self.http.delete(
                    trash, headers=self.alice).status_code, 404)
                self.assertEqual(self.http.delete(
                    remove, headers=self.bob).status_code, 404)
                self.assertEqual(self.http.delete(
                    remove, headers=self.alice).status_code, 200)
                self.assertEqual(get(read).status_code, 404)
                self.assertIn((kind, item), [
                    (i["kind"], i["id"])
                    for i in get("/vault/trash").json()["items"]])
                self.assertEqual(
                    get("/vault/trash", self.bob).json()["items"], [])
                for method in ("POST", "DELETE"):
                    url = trash + ("/restore" if method == "POST" else "")
                    self.assertEqual(self.http.request(
                        method, url, headers=self.bob).status_code, 404)

                self.assertEqual(self.http.post(
                    f"{trash}/restore", headers=self.alice).status_code, 200)
                self.assertEqual(get(read).content, expected)

                self.http.delete(remove, headers=self.alice)
                self.assertEqual(self.http.delete(
                    trash, headers=self.alice).status_code, 200)
                self.assertEqual(self.http.post(
                    f"{trash}/restore", headers=self.alice).status_code, 404)

    def share(self, kind, file_id, username="bob", headers=None, hours=1):
        return self.http.post(
            "/vault/shares", headers=headers or self.alice,
            json={"kind": kind, "file_id": file_id,
                  "username": username, "hours": hours})

    def test_shares_are_read_only_and_end(self):
        text_id = self.upload_text("shared.txt", "for bob")
        file_id, content = self.upload_binary(self.alice, "shared.pdf")

        for kind, item, expected in (
            ("document", text_id, b"for bob"), ("binary", file_id, content)
        ):
            with self.subTest(kind=kind):
                self.assertEqual(self.share(
                    kind, item, headers=self.bob, username="alice"
                ).status_code, 404)
                for name in ("alice", "nobody"):
                    self.assertEqual(
                        self.share(kind, item, name).status_code, 404)
                for hours in (0, 10_000):
                    self.assertEqual(self.share(
                        kind, item, hours=hours).status_code, 422)

                share_id = self.share(kind, item).json()["id"]
                url = f"/vault/shares/{share_id}/download"
                self.assertEqual(self.http.get(
                    url, headers=self.bob).content, expected)
                self.assertEqual(self.http.get(
                    url, headers=self.alice).status_code, 404)
                received = self.http.get(
                    "/vault/shares", headers=self.bob).json()["received"]
                self.assertIn(share_id, [s["id"] for s in received])
                self.assertIn(
                    f"{kind}_opened_by_recipient", self.events(self.alice))

                # Sharing gives no way to change or delete the original.
                remove = (f"/documents/private/{item}" if kind == "document"
                          else f"/vault/binary/files/{item}")
                self.assertEqual(self.http.delete(
                    remove, headers=self.bob).status_code, 404)

                with self.database() as db, db:
                    db.execute("UPDATE file_shares SET expires_at = 1 "
                               "WHERE id = ?", (share_id,))
                self.assertEqual(self.http.get(
                    url, headers=self.bob).status_code, 404)

                share_id = self.share(kind, item).json()["id"]
                url = f"/vault/shares/{share_id}/download"
                self.assertEqual(self.http.delete(
                    f"/vault/shares/{share_id}", headers=self.alice
                ).status_code, 204)
                self.assertEqual(self.http.get(
                    url, headers=self.bob).status_code, 404)

                # Trashing ends shares; restoring does not bring them back.
                share_id = self.share(kind, item).json()["id"]
                self.http.delete(remove, headers=self.alice)
                self.http.post(f"/vault/trash/{kind}/{item}/restore",
                               headers=self.alice)
                self.assertEqual(self.http.get(
                    f"/vault/shares/{share_id}/download", headers=self.bob
                ).status_code, 404)

    def test_admin_manages_accounts_but_not_files(self):
        me = lambda who: self.http.get("/auth/me", headers=who).json()
        self.assertEqual(me(self.alice)["role"], "admin")
        self.assertEqual(me(self.bob)["role"], "user")
        for path in ("/admin/users", "/admin/history-check"):
            self.assertEqual(
                self.http.get(path, headers=self.bob).status_code, 403)
            self.assertEqual(self.http.get(path).status_code, 401)

        def create(password, new_password=PASSWORD):
            return self.http.post("/admin/users", headers=self.alice, json={
                "username": "heidi", "new_password": new_password,
                "password": password})

        self.assertEqual(create("wrong").status_code, 403)
        self.assertEqual(create(PASSWORD, "short").status_code, 422)
        created = create(PASSWORD)
        self.assertEqual(created.status_code, 201, created.text)
        heidi = self.sign_in("heidi")
        self.assertEqual(me(heidi)["role"], "user")
        file_id, _ = self.upload_binary(heidi)
        self.assertEqual(self.http.get(
            f"/vault/binary/files/{file_id}/download", headers=self.alice
        ).status_code, 404)

        def change(user_id, headers=self.alice, **values):
            return self.http.patch(
                f"/admin/users/{user_id}", headers=headers,
                json={"password": PASSWORD} | values).status_code

        user_id = created.json()["id"]
        self.assertEqual(change(user_id, heidi, role="admin"), 403)
        self.assertEqual(change(me(self.alice)["user_id"], disabled=True), 409)
        self.assertEqual(change(user_id, disabled=True), 200)
        self.assertEqual(self.me(heidi), 401)
        blocked = self.http.post("/auth/token", json={
            "username": "heidi", "password": PASSWORD})
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(change(user_id, disabled=False, role="admin"), 200)
        self.assertEqual(self.http.get(
            "/admin/users", headers=self.sign_in("heidi")).status_code, 200)
        self.assertEqual(change(user_id, role="user"), 200)

        listing = self.http.get("/admin/users", headers=self.alice)
        self.assertNotIn("argon2", listing.text)
        self.assertTrue(self.http.get(
            "/admin/history-check", headers=self.alice).json()["intact"])

    def test_session_renewal_has_a_limit(self):
        session, _ = self.add_account("ivan")
        renewed = self.http.post("/auth/renew", headers=session)
        self.assertEqual(renewed.status_code, 200, renewed.text)
        fresh = {"Authorization": f"Bearer {renewed.json()['access_token']}"}
        self.assertEqual(self.me(fresh), 200)
        with self.database() as db, db:
            db.execute(
                "UPDATE user_sessions SET started_at = started_at - 28800 "
                "WHERE user_id = (SELECT id FROM users "
                "WHERE username = 'ivan')")
        self.assertEqual(
            self.http.post("/auth/renew", headers=fresh).status_code, 409)
        self.http.post("/auth/logout", headers=fresh)
        self.assertEqual(
            self.http.post("/auth/renew", headers=fresh).status_code, 401)

    def test_history_check_detects_changes(self):
        for _ in range(3):
            self.create()
        intact = self.run_module("backend.verify_history")
        self.assertEqual(intact.returncode, 0, intact.stderr)
        source = self.root / "backend/data/vault_organization.db"
        key = read_env_file(self.root / ".env")["SECUREVAULT_FINGERPRINT_KEY"]
        changes = (
            "UPDATE vault_events SET event_type = 'binary_deleted' "
            "WHERE id = 1",
            "DELETE FROM vault_events WHERE id = 1",
            "DELETE FROM vault_events WHERE id = "
            "(SELECT MAX(id) FROM vault_events)",
            "UPDATE vault_events SET owner_user_id = 99, mac = NULL "
            "WHERE id = 2",
            "DELETE FROM vault_history_head"
        )
        with patch.dict(os.environ, {"SECUREVAULT_FINGERPRINT_KEY": key}):
            for number, change in enumerate(changes):
                with self.subTest(change=change):
                    copy = self.root / f"history-{number}.db"
                    with closing(sqlite3.connect(source)) as old, \
                            closing(sqlite3.connect(copy)) as new:
                        old.backup(new)
                        self.assertTrue(verify_history(copy)["intact"])
                        with new:
                            new.execute(change)
                    self.assertFalse(verify_history(copy)["intact"])
                    # Starting the app again must not hide the change.
                    seal_existing_history(copy, key)
                    self.assertFalse(verify_history(copy)["intact"])

    def test_key_rotation_keeps_everything_readable(self):
        judy, _ = self.add_account("judy")
        file_id, content = self.upload_binary(judy, "judy.pdf")
        text_id = self.upload_text("rotate.txt", "still here")
        self.http.delete(f"/documents/private/{text_id}", headers=self.alice)
        setup = self.http.post(
            "/auth/two-factor/setup", headers=judy,
            json={"password": PASSWORD}).json()
        secret = base64.b32decode(setup["secret"])
        step = int(time.time()) // 30
        codes = self.http.post(
            "/auth/two-factor/enable", headers=judy,
            json={"code": two_factor.code_for_step(secret, step)}
        ).json()["recovery_codes"]
        # A record from before key names were stored.
        with closing(sqlite3.connect(
            self.root / "backend/data/vault_binary.db"
        )) as db, db:
            db.execute("UPDATE binary_documents SET key_id = NULL "
                       "WHERE id = ?", (file_id,))
        old = read_env_file(self.root / ".env")

        result = self.run_module("backend.rotate_key")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        new = read_env_file(self.root / ".env")
        self.assertEqual(
            {k for k in old if old[k] != new[k]},
            {"SECUREVAULT_UPLOAD_KEK_ID"})
        with self.database() as db:
            self.assertEqual(
                {row[0] for row in db.execute(
                    "SELECT key_id FROM encrypted_document_keys "
                    "UNION SELECT key_id FROM user_two_factor")},
                {new["SECUREVAULT_UPLOAD_KEK_ID"]})

        self.assertEqual(self.http.get(
            f"/vault/binary/files/{file_id}/download", headers=judy
        ).content, content)
        self.http.post(f"/vault/trash/document/{text_id}/restore",
                       headers=self.alice)
        self.assertEqual(self.http.get(
            f"/documents/{text_id}/encrypted-content", headers=self.alice
        ).text, "still here")
        for code in (two_factor.code_for_step(secret, step + 1), codes[0]):
            self.assertEqual(self.http.post("/auth/token", json={
                "username": "judy", "password": PASSWORD, "code": code
            }).status_code, 200)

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
