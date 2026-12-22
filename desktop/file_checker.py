"""Hash a downloaded file, delete it, ask the API, save the signed receipt.

This part does not depend on Telegram, so it works the same with Telethon or pytdbot.
"""

import json
import os
from pathlib import Path

from desktop import api_client
from desktop.hasher import hash_file

ROOT = Path(__file__).resolve().parent.parent
RECEIPTS_DIR = ROOT / "receipts"


def _delete_quietly(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _save_receipt(signed_receipt):
    RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)
    sha256 = signed_receipt["receipt"]["sha256"]
    path = RECEIPTS_DIR / (sha256[:12] + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(signed_receipt, f, indent=2, ensure_ascii=False)
    return path


def process_file(file_path, file_name, delete_after=True, save_receipt=True):
    """Returns a dict: file_name, sha256, verdict, source, summary, signed_receipt, receipt_path."""
    result = {
        "file_name": file_name,
        "sha256": None,
        "verdict": "UNVERIFIED",
        "source": "none",
        "summary": "",
        "signed_receipt": None,
        "receipt_path": None,
    }

    # 1. Hash locally, then delete the temporary file right away
    sha256 = None
    read_error = ""
    try:
        sha256 = hash_file(file_path)
    except OSError as e:
        read_error = str(e)
    finally:
        if delete_after:
            _delete_quietly(file_path)

    if sha256 is None:
        result["summary"] = "File could not be read (antivirus may have removed it): " + read_error
        return result
    result["sha256"] = sha256

    # 2. Ask the API (only the hash leaves this computer)
    try:
        signed = api_client.lookup(sha256, file_name)
    except api_client.ApiError as e:
        result["summary"] = str(e)
        return result

    receipt = signed["receipt"]
    result["verdict"] = receipt["verdict"]
    result["source"] = receipt["source"]
    result["summary"] = receipt["summary"]
    result["signed_receipt"] = signed

    # 3. Keep the signed receipt for offline verification
    if save_receipt:
        result["receipt_path"] = str(_save_receipt(signed))
    return result
