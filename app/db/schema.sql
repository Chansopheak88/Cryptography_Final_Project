-- One row per known SHA-256. The signature covers
-- sha256 + verdict + source + summary + timestamp (see app/lookup/local_db.py).
CREATE TABLE IF NOT EXISTS threats (
    sha256      TEXT PRIMARY KEY,
    verdict     TEXT NOT NULL CHECK (verdict IN ('KNOWN_MALICIOUS', 'NOT_FOUND', 'UNVERIFIED')),
    source      TEXT NOT NULL,
    summary     TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    signature   TEXT NOT NULL
);
