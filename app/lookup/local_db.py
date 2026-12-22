"""Local threat database: read, verify the signature, and save signed records."""

from app.core.crypto import sign_payload, verify_payload
from app.core.receipt import now_utc

RECORD_FIELDS = ("sha256", "verdict", "source", "summary", "timestamp")

STATUS_FOUND = "found"
STATUS_NOT_FOUND = "not_found"
STATUS_INVALID_SIGNATURE = "invalid_signature"


def _record_to_dict(row):
    """Only the fields that are covered by the signature."""
    record = {}
    for field in RECORD_FIELDS:
        record[field] = row[field]
    return record


def check_local(conn, sha256, public_key):
    """Look up a hash and verify its signature.

    Returns (status, record):
      ("found", record)             record exists and the signature is valid
      ("not_found", None)           no record
      ("invalid_signature", record) record exists but was modified, do NOT trust it
    """
    row = conn.execute("SELECT * FROM threats WHERE sha256 = ?", (sha256,)).fetchone()
    if row is None:
        return STATUS_NOT_FOUND, None

    record = _record_to_dict(row)
    if verify_payload(record, row["signature"], public_key):
        return STATUS_FOUND, record
    return STATUS_INVALID_SIGNATURE, record


def save_record(conn, sha256, verdict, source, summary, private_key, timestamp=None):
    """Sign a new record and store it (replaces an older row with the same hash)."""
    if timestamp is None:
        timestamp = now_utc()

    record = {
        "sha256": sha256,
        "verdict": verdict,
        "source": source,
        "summary": summary,
        "timestamp": timestamp,
    }
    signature = sign_payload(record, private_key)

    conn.execute(
        "INSERT OR REPLACE INTO threats (sha256, verdict, source, summary, timestamp, signature) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (sha256, verdict, source, summary, timestamp, signature),
    )
    conn.commit()
    return record
