"""Authenticator-app codes (RFC 6238) and one-time recovery codes.

Secrets are encrypted with a key derived from the DPAPI-protected KEK, so a
copied database is not enough to generate codes. Key backups include the KEK,
so two-factor sign-in keeps working after a restore.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from urllib.parse import quote, urlencode

import segno
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.security.windows_kek_store import load_protected_kek


STEP_SECONDS = 30
ALLOWED_DRIFT_STEPS = 1
RECOVERY_CODE_COUNT = 10
ISSUER = "SecureVault"


class TwoFactorUnavailable(RuntimeError):
    """The key that protects two-factor secrets cannot be used."""


def _load_kek(key_id):
    try:
        return load_protected_kek(
            os.environ["SECUREVAULT_UPLOAD_KEK_DIR"], key_id
        )["kek"]
    except Exception:
        raise TwoFactorUnavailable(
            "Two-factor key is unavailable"
        ) from None


def _derive(kek, purpose):
    return hmac.new(
        kek, b"securevault-two-factor-v1:" + purpose, hashlib.sha256
    ).digest()


def _context(user_id):
    return f"securevault-totp-v1:{user_id}".encode("ascii")


def generate_secret():
    return os.urandom(20)


def encrypt_secret(user_id, secret, key_id=None):
    """Return (key_id, nonce, encrypted secret)."""

    key_id = key_id or os.environ.get("SECUREVAULT_UPLOAD_KEK_ID", "")
    nonce = os.urandom(12)
    key = _derive(_load_kek(key_id), b"secret")

    return key_id, nonce, AESGCM(key).encrypt(nonce, secret, _context(user_id))


def decrypt_secret(user_id, record):
    key = _derive(_load_kek(record["key_id"]), b"secret")

    try:
        return AESGCM(key).decrypt(
            record["nonce"], record["secret"], _context(user_id)
        )
    except InvalidTag:
        raise TwoFactorUnavailable(
            "Two-factor secret cannot be opened"
        ) from None


def code_for_step(secret, step):
    digest = hmac.new(secret, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def matching_step(secret, code, now=None):
    """Return the time step a code belongs to, or None."""

    current = int(time.time() if now is None else now) // STEP_SECONDS
    matched = None

    for drift in range(-ALLOWED_DRIFT_STEPS, ALLOWED_DRIFT_STEPS + 1):
        step = current + drift
        if hmac.compare_digest(code_for_step(secret, step), code):
            matched = step

    return matched


def normalize_code(code):
    """Accept the spaces and hyphens people copy along with a code."""

    return re.sub(r"[\s-]", "", code).upper()


def is_app_code(code):
    return re.fullmatch(r"[0-9]{6}", code) is not None


def generate_recovery_codes():
    codes = []

    for _ in range(RECOVERY_CODE_COUNT):
        text = base64.b32encode(secrets.token_bytes(10)).decode("ascii")
        codes.append("-".join(text[i:i + 4] for i in range(0, 16, 4)))

    return codes


def hash_recovery_code(user_id, code, key_id):
    key = _derive(_load_kek(key_id), b"recovery")
    message = f"{user_id}:{normalize_code(code)}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def enrollment_details(username, secret):
    """Return what an authenticator app needs, including a QR matrix."""

    encoded = base64.b32encode(secret).decode("ascii")
    label = quote(f"{ISSUER}:{username}", safe=":")
    uri = f"otpauth://totp/{label}?" + urlencode(
        {"secret": encoded, "issuer": ISSUER}
    )
    matrix = segno.make(uri, error="m", micro=False).matrix

    return {
        "secret": encoded,
        "uri": uri,
        "qr": ["".join("1" if cell else "0" for cell in row)
               for row in matrix]
    }
