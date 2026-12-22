"""SQLite connection helpers."""

import sqlite3
from pathlib import Path

from app import config

SCHEMA_PATH = Path(__file__).parent / "schema.sql"


def get_connection(db_path=None):
    """Open a connection. Rows can be read like dictionaries."""
    if db_path is None:
        db_path = config.get_db_path()
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=None):
    """Create the tables if they do not exist yet."""
    conn = get_connection(db_path)
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
