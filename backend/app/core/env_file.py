"""Minimal reader for the local .env file written by backend.setup_vault."""

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[3]
ENV_PATH = PROJECT_ROOT / ".env"


def read_env_file(path=ENV_PATH):
    """Return KEY=VALUE pairs. A missing file is an empty configuration."""

    path = Path(path)

    if not path.is_file():
        return {}

    values = {}

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        name, separator, value = line.partition("=")

        if separator:
            values[name.strip()] = value.strip()

    return values


def load_env_file(path=ENV_PATH):
    """Load settings; variables already set in the shell take priority."""

    for name, value in read_env_file(path).items():
        os.environ.setdefault(name, value)
