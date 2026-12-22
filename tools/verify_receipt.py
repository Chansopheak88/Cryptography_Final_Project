"""Offline receipt verifier.

Usage (from the project root):
    python tools/verify_receipt.py receipt.json
    python tools/verify_receipt.py receipt.json --file C:\\path\\to\\file.zip
    python tools/verify_receipt.py receipt.json --public-key keys/public.pem

Exit codes:
    0 = VALID
    1 = INVALID (bad signature, tampered receipt, or file hash mismatch)
    2 = error (missing file, bad JSON, bad key)
"""

import argparse
import json
import os
import sys

# Allow running this file directly: python tools/verify_receipt.py
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.core.crypto import load_public_key  # noqa: E402
from app.core.receipt import SHA256_PATTERN, verify_signed_receipt  # noqa: E402
from desktop.hasher import hash_file  # noqa: E402

EXIT_VALID = 0
EXIT_INVALID = 1
EXIT_ERROR = 2


def verify_receipt_file(receipt_path, public_key_path, file_path=None):
    """Return (exit_code, message)."""
    try:
        public_key = load_public_key(public_key_path)
    except (OSError, ValueError) as e:
        return EXIT_ERROR, "ERROR: cannot load public key: " + str(e)

    try:
        with open(receipt_path, "r", encoding="utf-8") as f:
            signed = json.load(f)
    except OSError as e:
        return EXIT_ERROR, "ERROR: cannot read receipt: " + str(e)
    except json.JSONDecodeError as e:
        return EXIT_ERROR, "ERROR: receipt is not valid JSON: " + str(e)

    if not verify_signed_receipt(signed, public_key):
        return EXIT_INVALID, "INVALID: signature check failed (receipt was modified or signed with another key)"

    receipt = signed["receipt"]
    receipt_hash = str(receipt.get("sha256", "")).lower()
    if not SHA256_PATTERN.match(receipt_hash):
        return EXIT_INVALID, "INVALID: receipt has no valid sha256 field"

    if file_path is not None:
        try:
            actual_hash = hash_file(file_path)
        except OSError as e:
            return EXIT_ERROR, "ERROR: cannot read file: " + str(e)
        if actual_hash != receipt_hash:
            return EXIT_INVALID, (
                "INVALID: file hash does not match the receipt\n"
                "  receipt: " + receipt_hash + "\n"
                "  file:    " + actual_hash
            )
        return EXIT_VALID, "VALID: signature OK and file hash matches the receipt"

    return EXIT_VALID, "VALID: signature OK (no file given, file hash not checked)"


def main():
    parser = argparse.ArgumentParser(description="Verify a signed verification receipt offline.")
    parser.add_argument("receipt", help="path to the receipt JSON file")
    parser.add_argument("--file", default=None, help="optional file to re-hash and compare")
    parser.add_argument(
        "--public-key",
        default=os.path.join(ROOT, "keys", "public.pem"),
        help="path to the Ed25519 public key (default: keys/public.pem)",
    )
    args = parser.parse_args()

    code, message = verify_receipt_file(args.receipt, args.public_key, args.file)
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
