"""Start SecureVault with the settings created by backend.setup_vault.

Usage: python -m backend.run [--port 8766] [--reload]
"""

import argparse

import uvicorn

from backend.app.core.env_file import ENV_PATH, load_env_file
from backend.setup_vault import prepare_vault


def main():
    parser = argparse.ArgumentParser(description="Start SecureVault locally")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--reload", action="store_true")
    options = parser.parse_args()

    if not ENV_PATH.is_file():
        raise SystemExit(
            "SecureVault is not set up yet. Run: python -m backend.setup_vault"
        )

    load_env_file()

    # Upgrade databases created by an older version. Changes nothing else.
    try:
        prepare_vault()
    except (RuntimeError, ValueError, OSError) as error:
        raise SystemExit(f"Start stopped: {error}") from None

    print(f"Dashboard: http://127.0.0.1:{options.port}/vault")

    uvicorn.run(
        "backend.api_main:app",
        host="127.0.0.1",
        port=options.port,
        reload=options.reload
    )


if __name__ == "__main__":
    main()
