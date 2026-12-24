"""Set a new password for an account whose password was forgotten.

Runs only on the computer that hosts the vault. Documents stay readable,
because their encryption does not depend on the account password.

Usage: python -m backend.reset_password --username alice
Add --remove-two-factor if the authenticator app and recovery codes are lost.
"""

import argparse
import os
import sqlite3
from pathlib import Path

from backend.app.api.vault_organizer import record_event
from backend.app.core.env_file import ENV_PATH, load_env_file
from backend.app.database.two_factor_repository import (
    get_two_factor,
    remove_two_factor
)
from backend.app.database.user_repository import (
    list_usernames,
    reset_password
)
from backend.setup_vault import read_new_password


def main():
    parser = argparse.ArgumentParser(
        description="Reset a forgotten SecureVault password"
    )
    parser.add_argument("--username", required=True)
    parser.add_argument(
        "--remove-two-factor", action="store_true",
        help="also turn off two-factor sign-in"
    )
    options = parser.parse_args()

    try:
        if not ENV_PATH.is_file():
            raise RuntimeError(
                "This vault is not set up. Run: python -m backend.setup_vault"
            )

        load_env_file()
        db_path = Path(os.environ["SECUREVAULT_UPLOAD_DB_PATH"])
        usernames = list_usernames(db_path)

        if options.username not in usernames:
            raise ValueError(
                f"No account named '{options.username}'. "
                f"Existing accounts: {', '.join(usernames) or 'none'}"
            )

        user_id = reset_password(
            options.username, read_new_password(), db_path
        )

        two_factor_removed = (
            options.remove_two_factor and remove_two_factor(user_id, db_path)
        )
        two_factor = get_two_factor(user_id, db_path)

    except (ValueError, RuntimeError, sqlite3.Error) as error:
        raise SystemExit(f"Reset stopped: {error}") from None

    print(f"Password reset for '{options.username}'. All sessions ended.")
    print(
        "If sign-in says there were too many attempts, wait 15 minutes or "
        "restart the app."
    )

    if two_factor_removed:
        print("Two-factor sign-in is now off for this account.")
    elif two_factor is not None and two_factor["enabled"]:
        print("Two-factor sign-in is still on for this account.")

    try:
        record_event(user_id, "password_reset")

        if two_factor_removed:
            record_event(user_id, "two_factor_disabled")
    except Exception:
        # The reset itself has succeeded, so report this without failing.
        print("Warning: the reset could not be added to the activity history.")


if __name__ == "__main__":
    main()
