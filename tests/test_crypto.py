import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.crypto import canonical_json, sign_payload, verify_payload


@pytest.fixture
def private_key():
    return Ed25519PrivateKey.generate()


def test_canonical_json_ignores_key_order():
    a = {"b": 1, "a": 2}
    b = {"a": 2, "b": 1}
    assert canonical_json(a) == canonical_json(b)


def test_valid_signature(private_key):
    payload = {"name": "test", "value": 123}
    signature = sign_payload(payload, private_key)
    assert verify_payload(payload, signature, private_key.public_key()) is True


def test_signature_still_valid_when_key_order_changes(private_key):
    signature = sign_payload({"a": 1, "b": 2}, private_key)
    assert verify_payload({"b": 2, "a": 1}, signature, private_key.public_key()) is True


def test_tampered_payload_is_rejected(private_key):
    payload = {"verdict": "KNOWN_MALICIOUS"}
    signature = sign_payload(payload, private_key)
    payload["verdict"] = "NOT_FOUND"
    assert verify_payload(payload, signature, private_key.public_key()) is False


def test_wrong_public_key_is_rejected(private_key):
    other_key = Ed25519PrivateKey.generate()
    payload = {"x": 1}
    signature = sign_payload(payload, private_key)
    assert verify_payload(payload, signature, other_key.public_key()) is False


def test_garbage_signature_is_rejected(private_key):
    assert verify_payload({"x": 1}, "not-base64!!", private_key.public_key()) is False
    assert verify_payload({"x": 1}, "AAAA", private_key.public_key()) is False
