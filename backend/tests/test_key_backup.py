"""Recover a vault from its key backup after the original key is lost."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from backend.app.security.key_backup import (
    KeyBackupError,
    create_backup,
    open_backup
)


PROJECT = Path(__file__).resolve().parents[2]
PASSPHRASE = "violet anchor timber quartz"

ADD_FILES = """
from backend.app.core.env_file import load_env_file
load_env_file()
import os
from backend.app.api.vault_binary import create_binary
from backend.app.database.owned_document_repository import (
    create_owned_document)
from backend.app.security.encrypted_upload_service import (
    store_encrypted_upload)
from backend.app.security.fingerprints import fingerprint
content = b"tax records"
document = create_owned_document(1, "tax.txt", len(content),
                                 fingerprint(content))
store_encrypted_upload(
    os.environ["SECUREVAULT_UPLOAD_DB_PATH"],
    os.environ["SECUREVAULT_UPLOAD_STORAGE_DIR"],
    os.environ["SECUREVAULT_UPLOAD_KEK_DIR"],
    document, 1, "tax.txt", content,
    os.environ["SECUREVAULT_UPLOAD_KEK_ID"])
create_binary(owner=1, filename="a.pdf", body=b"%PDF-1.4 x %%EOF")
from backend.app.database.two_factor_repository import save_pending_secret
from backend.app.security.two_factor import encrypt_secret
save_pending_secret(1, *encrypt_secret(1, b"s" * 20))
"""


class TestBackupFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keks = {"key-1": os.urandom(32), "key-2": os.urandom(32)}
        cls.blob = create_backup(cls.keks, "key-2", "f" * 48, PASSPHRASE)

    def test_round_trip_hides_all_secrets(self):
        opened = open_backup(self.blob, PASSPHRASE)
        self.assertEqual(opened["keks"], self.keks)
        self.assertEqual(opened["active_key_id"], "key-2")
        self.assertEqual(opened["fingerprint_key"], "f" * 48)
        self.assertNotIn(b"key-1", self.blob)
        self.assertNotIn(b"f" * 48, self.blob)

    def test_wrong_passphrase_and_damage_are_rejected(self):
        with self.assertRaisesRegex(KeyBackupError, "Wrong passphrase"):
            open_backup(self.blob, PASSPHRASE + "!")

        damaged = json.loads(self.blob)
        first = damaged["data"][0]
        damaged["data"] = ("B" if first == "A" else "A") + damaged["data"][1:]
        with self.assertRaisesRegex(KeyBackupError, "damaged"):
            open_backup(json.dumps(damaged).encode(), PASSPHRASE)

    def test_other_files_and_weak_passphrases_are_rejected(self):
        for blob in (b"", b"\xff\xfe", b"[]", b"{}", b'{"format": "x"}'):
            with self.subTest(blob=blob), self.assertRaises(KeyBackupError):
                open_backup(blob, PASSPHRASE)
        for weak in ("short", "a" * 30):
            with self.subTest(weak=weak), self.assertRaises(KeyBackupError):
                create_backup(self.keks, "key-1", "f" * 48, weak)


class TestRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.temp = Path(temp.name)
        cls.env = {
            name: value for name, value in os.environ.items()
            if not name.startswith("SECUREVAULT_")
        }
        cls.env["SECUREVAULT_NEW_PASSWORD"] = "correct horse battery"
        cls.env["SECUREVAULT_BACKUP_PASSPHRASE"] = PASSPHRASE

        cls.original = cls.new_copy("original")
        cls.backup = cls.temp / "keys.svbackup"
        for command in (
            ("-m", "backend.setup_vault", "--username", "alice"),
            ("-c", ADD_FILES),
            ("-m", "backend.key_backup", "export", str(cls.backup))
        ):
            result = cls.python(cls.original, *command)
            assert result.returncode == 0, result.stderr

    @classmethod
    def new_copy(cls, name):
        root = cls.temp / name
        shutil.copytree(
            PROJECT / "backend", root / "backend",
            ignore=shutil.ignore_patterns("data", "tests", "__pycache__")
        )
        return root

    @classmethod
    def python(cls, root, *arguments):
        return subprocess.run(
            [sys.executable, *arguments], cwd=root, env=cls.env,
            capture_output=True, text=True, timeout=60
        )

    def copy_with_data(self, name):
        root = self.new_copy(name)
        for folder in (
            "backend/data", "runtime/encrypted-files", "runtime/binary-files"
        ):
            shutil.copytree(self.original / folder, root / folder)
        return root

    def restore(self, root):
        return self.python(
            root, "-m", "backend.key_backup", "restore", str(self.backup))

    def test_files_open_after_key_and_settings_are_lost(self):
        root = self.copy_with_data("recovered")

        # Running setup first must not create a useless new key.
        too_early = self.python(
            root, "-m", "backend.setup_vault", "--username", "bob")
        self.assertNotEqual(too_early.returncode, 0)
        self.assertIn("key_backup restore", too_early.stderr)
        self.assertFalse((root / ".env").exists())

        result = self.restore(root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2 of 2 encrypted files open", result.stdout)

        # The restored vault starts and keeps working.
        started = self.python(root, "-c", (
            "from backend.app.core.env_file import load_env_file;"
            "load_env_file();"
            "import backend.api_main as m;"
            "assert m.encrypted_upload_activation['registered'];"
            "from backend.app.api.auth import get_two_factor, two_factor;"
            "record = get_two_factor(1);"
            "assert two_factor.decrypt_secret(1, record) == b's' * 20"
        ))
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertEqual(self.restore(root).returncode, 0)

    def test_key_file_from_another_account_is_kept_but_replaced(self):
        root = self.copy_with_data("copied-key")
        key_dir = root / "runtime/protected-keys"
        key_dir.mkdir()
        (key_dir / "vault-kek-1.dpapi").write_bytes(b"not readable here")

        result = self.restore(root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2 of 2", result.stdout)
        self.assertEqual(len(list(key_dir.glob("*.unreadable-*"))), 1)

    def test_restore_refuses_to_overwrite_another_vault(self):
        root = self.new_copy("other")
        self.python(
            root, "-m", "backend.setup_vault", "--username", "bob"
        ).check_returncode()
        files = [root / ".env",
                 root / "runtime/protected-keys/vault-kek-1.dpapi"]
        before = [file.read_bytes() for file in files]

        result = self.restore(root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("different vault", result.stderr)
        self.assertEqual([file.read_bytes() for file in files], before)

    def test_check_reports_a_missing_file(self):
        root = self.copy_with_data("incomplete")
        next((root / "runtime/encrypted-files").glob("*.svenc")).unlink()
        result = self.restore(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("1 of 2", result.stdout)
        self.assertIn("Cannot open document 1", result.stdout)

    def test_export_never_overwrites_or_writes_into_the_project(self):
        inside = self.original / "keys.svbackup"
        before = self.backup.read_bytes()
        for target in (inside, self.backup):
            with self.subTest(target=target.name):
                result = self.python(
                    self.original, "-m", "backend.key_backup",
                    "export", str(target))
                self.assertNotEqual(result.returncode, 0)
        self.assertFalse(inside.exists())
        self.assertEqual(self.backup.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
