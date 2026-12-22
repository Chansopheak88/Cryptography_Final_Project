"""Lookup order: local SQLite -> MalwareBazaar -> UNVERIFIED (VirusTotal comes later)."""

import logging

from app.core.receipt import create_signed_receipt
from app.lookup import local_db, malwarebazaar

logger = logging.getLogger(__name__)


def run_lookup(sha256, file_name, conn, private_key, public_key):
    """Check one hash and return a signed receipt (dict)."""
    sha256 = sha256.strip().lower()

    # Tier 1: local database (signature is verified before we trust it)
    status, record = local_db.check_local(conn, sha256, public_key)

    if status == local_db.STATUS_FOUND:
        summary = record["summary"] + " (cached, originally from " + record["source"] + ")"
        return create_signed_receipt(
            sha256, file_name, record["verdict"], "local_db", summary, private_key
        )

    tamper_note = ""
    if status == local_db.STATUS_INVALID_SIGNATURE:
        logger.warning("Local record for %s has an invalid signature, ignoring it", sha256)
        tamper_note = " Local record had an invalid signature and was ignored."

    # Tier 2: MalwareBazaar
    result = malwarebazaar.query_hash(sha256)

    if result["status"] == malwarebazaar.STATUS_FOUND:
        saved = local_db.save_record(
            conn, sha256, "KNOWN_MALICIOUS", "malwarebazaar", result["summary"], private_key
        )
        return create_signed_receipt(
            sha256, file_name, saved["verdict"], saved["source"], saved["summary"], private_key
        )

    # Tier 3: VirusTotal is not built yet, so unknown hashes stay UNVERIFIED.
    # We do not save UNVERIFIED results, so the hash is checked again next time.
    if result["status"] == malwarebazaar.STATUS_ERROR:
        summary = "Could not complete the check: " + result["summary"] + "." + tamper_note
    else:
        summary = "Not found in local database or MalwareBazaar. VirusTotal check not available yet." + tamper_note

    return create_signed_receipt(sha256, file_name, "UNVERIFIED", "none", summary, private_key)
