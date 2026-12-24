"""Portable key backup, protected by a passphrase instead of DPAPI.

Argon2id turns the passphrase into an AES-256-GCM key. The backup holds the
key-encryption keys and the fingerprint key, never documents or accounts.
"""

import base64
import json
import os

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.security.kek_config import validate_kek_id
from backend.app.security.key_wrapping import check_key


FORMAT = "securevault-key-backup"
VERSION = 1
MIN_PASSPHRASE_LENGTH = 16
MAX_BACKUP_BYTES = 1024 * 1024

# Fixed for version 1. Never read cost settings from the file: a forged
# file could then demand unlimited memory.
KDF = {"time_cost": 4, "memory_cost": 256 * 1024, "parallelism": 4}


class KeyBackupError(ValueError):
    """The backup cannot be created or opened."""


def check_passphrase(passphrase):
    if len(passphrase) < MIN_PASSPHRASE_LENGTH or len(set(passphrase)) < 6:
        raise KeyBackupError(
            f"Passphrase must contain at least {MIN_PASSPHRASE_LENGTH} "
            "characters and must not be repetitive. Four or more random "
            "words work well."
        )


def _derive_key(passphrase, salt):
    return hash_secret_raw(
        passphrase.encode("utf-8"), salt, hash_len=32, type=Type.ID, **KDF
    )


def _context(salt):
    return f"{FORMAT}:v{VERSION}:".encode("ascii") + salt


def create_backup(keks, active_key_id, fingerprint_key, passphrase):
    """Return backup file bytes for {key_id: kek}."""

    check_passphrase(passphrase)

    for key_id, kek in keks.items():
        validate_kek_id(key_id)
        check_key(kek, "KEK")

    if active_key_id not in keks:
        raise KeyBackupError("The active key is missing")

    secret = json.dumps({
        "keks": {
            key_id: base64.b64encode(kek).decode("ascii")
            for key_id, kek in keks.items()
        },
        "active_key_id": active_key_id,
        "fingerprint_key": fingerprint_key
    }).encode("utf-8")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    sealed = AESGCM(_derive_key(passphrase, salt)).encrypt(
        nonce, secret, _context(salt)
    )

    return json.dumps({
        "format": FORMAT,
        "version": VERSION,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "data": base64.b64encode(sealed).decode("ascii")
    }, indent=2).encode("ascii")


def open_backup(blob, passphrase):
    """Decrypt and validate a backup created by create_backup."""

    try:
        if len(blob) > MAX_BACKUP_BYTES:
            raise ValueError("Too large")

        outer = json.loads(blob)

        if outer["format"] != FORMAT:
            raise ValueError("Wrong format")

        version = outer["version"]
        salt, nonce, sealed = (
            base64.b64decode(outer[name], validate=True)
            for name in ("salt", "nonce", "data")
        )

        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError("Wrong sizes")

    except (ValueError, KeyError, TypeError):
        raise KeyBackupError("This is not a SecureVault key backup") from None

    if version != VERSION:
        raise KeyBackupError("This backup needs a newer SecureVault version")

    try:
        secret = AESGCM(_derive_key(passphrase, salt)).decrypt(
            nonce, sealed, _context(salt)
        )
    except InvalidTag:
        raise KeyBackupError(
            "Wrong passphrase, or the backup file is damaged"
        ) from None

    contents = json.loads(secret)
    contents["keks"] = {
        validate_kek_id(key_id): base64.b64decode(encoded, validate=True)
        for key_id, encoded in contents["keks"].items()
    }

    for kek in contents["keks"].values():
        check_key(kek, "Backup KEK")

    return contents
