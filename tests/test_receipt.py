import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.receipt import (
    build_receipt,
    create_signed_receipt,
    verify_signed_receipt,
)
from desktop.hasher import hash_file
from tools.verify_receipt import EXIT_ERROR, EXIT_INVALID, EXIT_VALID, verify_receipt_file

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def private_key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def public_key_path(tmp_path, private_key):
    path = tmp_path / "public.pem"
    path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return path


@pytest.fixture
def sample_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_text("harmless test content")
    return path


@pytest.fixture
def signed(private_key, sample_file):
    return create_signed_receipt(
        sha256=hash_file(sample_file),
        file_name="sample.txt",
        verdict="KNOWN_MALICIOUS",
        source="local_db",
        summary="test file",
        private_key=private_key,
    )


@pytest.fixture
def receipt_path(tmp_path, signed):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    return path


def test_receipt_has_required_fields(signed):
    receipt = signed["receipt"]
    for field in ("sha256", "file_name", "verdict", "source", "summary", "timestamp"):
        assert field in receipt
    assert signed["algorithm"] == "Ed25519"


def test_invalid_verdict_is_rejected():
    with pytest.raises(ValueError):
        build_receipt("a" * 64, "f.txt", "CLEAN", "local_db", "x")


def test_invalid_sha256_is_rejected():
    with pytest.raises(ValueError):
        build_receipt("abc", "f.txt", "NOT_FOUND", "local_db", "x")


def test_sha256_is_lowercased():
    receipt = build_receipt("A" * 64, "f.txt", "NOT_FOUND", "local_db", "x")
    assert receipt["sha256"] == "a" * 64


def test_valid_receipt_signature(signed, private_key):
    assert verify_signed_receipt(signed, private_key.public_key()) is True


def test_tampered_verdict_is_invalid(signed, private_key):
    signed["receipt"]["verdict"] = "NOT_FOUND"
    assert verify_signed_receipt(signed, private_key.public_key()) is False


def test_tampered_hash_is_invalid(signed, private_key):
    signed["receipt"]["sha256"] = "0" * 64
    assert verify_signed_receipt(signed, private_key.public_key()) is False


def test_missing_signature_is_invalid(signed, private_key):
    del signed["signature"]
    assert verify_signed_receipt(signed, private_key.public_key()) is False


def test_verify_file_valid_without_file(receipt_path, public_key_path):
    code, message = verify_receipt_file(receipt_path, public_key_path)
    assert code == EXIT_VALID
    assert message.startswith("VALID")


def test_verify_file_valid_with_matching_file(receipt_path, public_key_path, sample_file):
    code, message = verify_receipt_file(receipt_path, public_key_path, sample_file)
    assert code == EXIT_VALID
    assert message.startswith("VALID")


def test_file_hash_mismatch_is_invalid(receipt_path, public_key_path, tmp_path):
    other_file = tmp_path / "other.txt"
    other_file.write_text("this is a different file")
    code, message = verify_receipt_file(receipt_path, public_key_path, other_file)
    assert code == EXIT_INVALID
    assert message.startswith("INVALID")


def test_tampered_receipt_file_is_invalid(receipt_path, public_key_path):
    data = json.loads(receipt_path.read_text(encoding="utf-8"))
    data["receipt"]["verdict"] = "NOT_FOUND"
    receipt_path.write_text(json.dumps(data), encoding="utf-8")
    code, message = verify_receipt_file(receipt_path, public_key_path)
    assert code == EXIT_INVALID
    assert message.startswith("INVALID")


def test_missing_receipt_is_error(tmp_path, public_key_path):
    code, _ = verify_receipt_file(tmp_path / "nope.json", public_key_path)
    assert code == EXIT_ERROR


def test_cli_exit_codes(receipt_path, public_key_path, sample_file, tmp_path):
    script = str(ROOT / "tools" / "verify_receipt.py")
    base = [sys.executable, script, str(receipt_path), "--public-key", str(public_key_path)]

    ok = subprocess.run(base + ["--file", str(sample_file)], capture_output=True, text=True)
    assert ok.returncode == 0
    assert "VALID" in ok.stdout

    other = tmp_path / "other.txt"
    other.write_text("different")
    bad = subprocess.run(base + ["--file", str(other)], capture_output=True, text=True)
    assert bad.returncode == 1
    assert "INVALID" in bad.stdout
