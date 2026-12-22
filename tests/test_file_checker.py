import json

from desktop import api_client, file_checker

FAKE_SIGNED = {
    "receipt": {
        "sha256": "b" * 64,
        "file_name": "a.txt",
        "verdict": "KNOWN_MALICIOUS",
        "source": "local_db",
        "summary": "fake",
        "timestamp": "2026-01-01T00:00:00Z",
    },
    "signature": "fake",
    "algorithm": "Ed25519",
}


def make_file(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("harmless test content")
    return path


def test_file_is_hashed_deleted_and_receipt_saved(tmp_path, monkeypatch):
    path = make_file(tmp_path)
    sent = {}

    def fake_lookup(sha256, file_name):
        sent["sha256"] = sha256
        sent["file_name"] = file_name
        return FAKE_SIGNED

    monkeypatch.setattr(api_client, "lookup", fake_lookup)
    monkeypatch.setattr(file_checker, "RECEIPTS_DIR", tmp_path / "receipts")

    result = file_checker.process_file(str(path), "a.txt")

    assert not path.exists()                     # temp file removed
    assert len(sent["sha256"]) == 64             # only the hash was sent
    assert result["verdict"] == "KNOWN_MALICIOUS"
    saved = json.loads(open(result["receipt_path"], encoding="utf-8").read())
    assert saved["receipt"]["sha256"] == "b" * 64


def test_api_down_gives_unverified_and_still_deletes_file(tmp_path, monkeypatch):
    path = make_file(tmp_path)

    def broken_lookup(sha256, file_name):
        raise api_client.ApiError("Cannot reach verification API")

    monkeypatch.setattr(api_client, "lookup", broken_lookup)
    result = file_checker.process_file(str(path), "a.txt")

    assert not path.exists()
    assert result["verdict"] == "UNVERIFIED"
    assert result["sha256"] is not None
    assert "Cannot reach" in result["summary"]


def test_missing_file_gives_unverified(tmp_path):
    result = file_checker.process_file(str(tmp_path / "nope.txt"), "nope.txt")
    assert result["verdict"] == "UNVERIFIED"
    assert result["sha256"] is None
