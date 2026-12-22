"""Add the EICAR test file to the local threat database as a signed KNOWN_MALICIOUS record.

EICAR is the standard harmless antivirus test file, so the demo does not need real malware.

Usage (from the project root):
    python scripts/seed_eicar.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import config  # noqa: E402
from app.core.crypto import load_private_key  # noqa: E402
from app.db.connection import get_connection, init_db  # noqa: E402
from app.lookup import local_db  # noqa: E402

# SHA-256 of the standard 68-byte EICAR test string
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def main():
    private_key = load_private_key(config.get_private_key_path())
    init_db()
    conn = get_connection()
    local_db.save_record(
        conn,
        EICAR_SHA256,
        "KNOWN_MALICIOUS",
        "eicar_test",
        "EICAR standard antivirus test file (harmless, used for demos)",
        private_key,
    )
    conn.close()
    print("Saved EICAR record to", config.get_db_path())


if __name__ == "__main__":
    main()
