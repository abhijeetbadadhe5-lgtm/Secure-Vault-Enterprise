"""Check that the activity history was not edited or truncated.

Usage: python -m backend.verify_history
"""

import sqlite3

from backend.app.api.vault_organizer import SIDE_DB
from backend.app.security.history_seal import verify_history
from backend.key_backup import require_setup


def main():
    try:
        require_setup()
        result = verify_history(SIDE_DB)
    except (RuntimeError, sqlite3.Error) as error:
        raise SystemExit(f"Stopped: {error}") from None

    if not result["intact"]:
        raise SystemExit(f"NOT INTACT: {result['problem']}")

    print(f"Intact: {result['events']} events verified.")


if __name__ == "__main__":
    main()
