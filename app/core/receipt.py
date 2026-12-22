"""Build and sign verification receipts."""

import re
from datetime import datetime, timezone

from app.core.crypto import sign_payload, verify_payload

VERDICTS = ("KNOWN_MALICIOUS", "NOT_FOUND", "UNVERIFIED")
ALGORITHM = "Ed25519"
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_receipt(sha256, file_name, verdict, source, summary, timestamp=None):
    """Create the receipt dict (not signed yet)."""
    sha256 = str(sha256).strip().lower()
    if not SHA256_PATTERN.match(sha256):
        raise ValueError("sha256 must be 64 hex characters")
    if verdict not in VERDICTS:
        raise ValueError("verdict must be one of: " + ", ".join(VERDICTS))

    if timestamp is None:
        timestamp = now_utc()

    return {
        "sha256": sha256,
        "file_name": file_name,
        "verdict": verdict,
        "source": source,
        "summary": summary,
        "timestamp": timestamp,
    }


def sign_receipt(receipt, private_key):
    """Wrap the receipt with its Ed25519 signature."""
    return {
        "receipt": receipt,
        "signature": sign_payload(receipt, private_key),
        "algorithm": ALGORITHM,
    }


def create_signed_receipt(sha256, file_name, verdict, source, summary, private_key, timestamp=None):
    """Build and sign in one step."""
    receipt = build_receipt(sha256, file_name, verdict, source, summary, timestamp)
    return sign_receipt(receipt, private_key)


def verify_signed_receipt(signed_receipt, public_key):
    """Return True only if the receipt is well formed and the signature is valid."""
    if not isinstance(signed_receipt, dict):
        return False
    receipt = signed_receipt.get("receipt")
    signature = signed_receipt.get("signature")
    if not isinstance(receipt, dict) or not isinstance(signature, str):
        return False
    if signed_receipt.get("algorithm") != ALGORITHM:
        return False
    return verify_payload(receipt, signature, public_key)
