"""In-memory login throttling for the single-process local server."""

import math
import threading
import time


class LoginLimiter:
    """Limit failures per client and username, and per client overall.

    Attempts are counted before the password check, so parallel requests
    cannot slip past the limit. A successful login gives its attempt back.
    """

    def __init__(
        self,
        max_per_account=5,
        max_per_client=20,
        window_seconds=900,
        clock=time.monotonic
    ):
        self._max_per_account = max_per_account
        self._max_per_client = max_per_client
        self._window = window_seconds
        self._clock = clock
        self._attempts = {}
        self._lock = threading.Lock()

    def _keys(self, client, username):
        return (
            ((client, username), self._max_per_account),
            ((client, None), self._max_per_client)
        )

    def _prune(self, now):
        cutoff = now - self._window

        for key in list(self._attempts):
            recent = [t for t in self._attempts[key] if t > cutoff]

            if recent:
                self._attempts[key] = recent
            else:
                del self._attempts[key]

    def reserve(self, client, username):
        """Count an attempt; return seconds to wait, or 0 if allowed."""

        with self._lock:
            now = self._clock()
            self._prune(now)

            for key, limit in self._keys(client, username):
                attempts = self._attempts.get(key, [])

                if len(attempts) >= limit:
                    remaining = attempts[0] + self._window - now
                    return max(1, math.ceil(remaining))

            for key, _ in self._keys(client, username):
                self._attempts.setdefault(key, []).append(now)

            return 0

    def succeeded(self, client, username):
        """Clear the account's failures and give back this attempt."""

        with self._lock:
            self._attempts.pop((client, username), None)
            attempts = self._attempts.get((client, None))

            if attempts:
                attempts.pop()

    def release(self, client, username):
        """Give back an unfinished attempt without clearing failures."""

        with self._lock:
            for key, _ in self._keys(client, username):
                attempts = self._attempts.get(key)

                if attempts:
                    attempts.pop()

                if not attempts:
                    self._attempts.pop(key, None)

    def reset(self):
        with self._lock:
            self._attempts.clear()
