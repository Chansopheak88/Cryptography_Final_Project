import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import config
from app.api import routes
from app.core.receipt import verify_signed_receipt
from app.db.connection import get_connection, init_db
from app.lookup import malwarebazaar
from app.lookup.pipeline import run_lookup

HASH = "a" * 64


@pytest.fixture
def private_key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def conn(tmp_path):
    db_path = tmp_path / "test.db"
    init_db(db_path)
    connection = get_connection(db_path)
    yield connection
    connection.close()


def fake_mb(monkeypatch, status, summary="MalwareBazaar: TestFamily (exe), first seen 2026-01-01"):
    calls = []

    def fake_query(sha256):
        calls.append(sha256)
        return {"status": status, "summary": summary}

    monkeypatch.setattr(malwarebazaar, "query_hash", fake_query)
    return calls


def test_malwarebazaar_hit_is_saved_signed_and_cached(conn, private_key, monkeypatch):
    calls = fake_mb(monkeypatch, malwarebazaar.STATUS_FOUND)
    public_key = private_key.public_key()

    first = run_lookup(HASH, "bad.exe", conn, private_key, public_key)
    assert first["receipt"]["verdict"] == "KNOWN_MALICIOUS"
    assert first["receipt"]["source"] == "malwarebazaar"
    assert verify_signed_receipt(first, public_key)

    second = run_lookup(HASH, "bad.exe", conn, private_key, public_key)
    assert second["receipt"]["verdict"] == "KNOWN_MALICIOUS"
    assert second["receipt"]["source"] == "local_db"
    assert len(calls) == 1  # second answer came from SQLite, not the API


def test_unknown_hash_is_unverified(conn, private_key, monkeypatch):
    fake_mb(monkeypatch, malwarebazaar.STATUS_NOT_FOUND)
    result = run_lookup(HASH, "x.zip", conn, private_key, private_key.public_key())
    assert result["receipt"]["verdict"] == "UNVERIFIED"
    assert verify_signed_receipt(result, private_key.public_key())


def test_api_error_is_unverified_and_not_saved(conn, private_key, monkeypatch):
    calls = fake_mb(monkeypatch, malwarebazaar.STATUS_ERROR, "MalwareBazaar returned HTTP 500")
    public_key = private_key.public_key()
    result = run_lookup(HASH, "x.zip", conn, private_key, public_key)
    assert result["receipt"]["verdict"] == "UNVERIFIED"
    assert "HTTP 500" in result["receipt"]["summary"]

    run_lookup(HASH, "x.zip", conn, private_key, public_key)
    assert len(calls) == 2  # nothing was cached, so it asked again


def test_tampered_local_record_is_not_trusted(conn, private_key, monkeypatch):
    fake_mb(monkeypatch, malwarebazaar.STATUS_NOT_FOUND)
    public_key = private_key.public_key()

    # First get a real record into the database
    fake_mb(monkeypatch, malwarebazaar.STATUS_FOUND)
    run_lookup(HASH, "bad.exe", conn, private_key, public_key)

    # Attacker changes the verdict in SQLite
    conn.execute("UPDATE threats SET verdict = 'NOT_FOUND' WHERE sha256 = ?", (HASH,))
    conn.commit()

    # Now MalwareBazaar says not found, so we must NOT return the tampered NOT_FOUND as a trusted answer
    fake_mb(monkeypatch, malwarebazaar.STATUS_NOT_FOUND)
    result = run_lookup(HASH, "bad.exe", conn, private_key, public_key)
    assert result["receipt"]["verdict"] == "UNVERIFIED"
    assert "invalid signature" in result["receipt"]["summary"]


def test_missing_malwarebazaar_key_is_error(monkeypatch):
    monkeypatch.delenv("MALWAREBAZAAR_API_KEY", raising=False)
    result = malwarebazaar.query_hash(HASH)
    assert result["status"] == malwarebazaar.STATUS_ERROR


def test_lookup_endpoint(tmp_path, private_key, monkeypatch):
    from app.main import app

    monkeypatch.setenv("DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setattr(routes, "get_keys", lambda: (private_key, private_key.public_key()))
    fake_mb(monkeypatch, malwarebazaar.STATUS_FOUND)

    with TestClient(app) as client:
        response = client.post("/v1/lookup", json={"sha256": HASH.upper(), "file_name": "bad.exe"})
        assert response.status_code == 200
        body = response.json()
        assert body["receipt"]["verdict"] == "KNOWN_MALICIOUS"
        assert body["receipt"]["sha256"] == HASH  # lowercased
        assert verify_signed_receipt(body, private_key.public_key())

        bad = client.post("/v1/lookup", json={"sha256": "not-a-hash"})
        assert bad.status_code == 422
