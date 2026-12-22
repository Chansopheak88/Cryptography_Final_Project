"""Reads settings from the .env file (project root) and environment variables."""

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _project_path(value):
    """Turn a relative path from .env into an absolute path based on the project root."""
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    return path


def get_db_path():
    return _project_path(os.getenv("DB_PATH", "data/threats.db"))


def get_private_key_path():
    return _project_path(os.getenv("ED25519_PRIVATE_KEY_PATH", "keys/private.pem"))


def get_public_key_path():
    return _project_path(os.getenv("ED25519_PUBLIC_KEY_PATH", "keys/public.pem"))


def get_malwarebazaar_key():
    return os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
