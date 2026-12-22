"""Ed25519 signing and verification of canonical JSON payloads."""

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json(payload):
    """Turn a dict into stable bytes: sorted keys, no extra spaces, UTF-8.

    The same dict always gives the same bytes, so signatures stay valid
    no matter how the JSON file was formatted or key order changed.
    """
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def load_private_key(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Not an Ed25519 private key: " + str(path))
    return key


def load_public_key(path):
    with open(path, "rb") as f:
        key = serialization.load_pem_public_key(f.read())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Not an Ed25519 public key: " + str(path))
    return key


def sign_payload(payload, private_key):
    """Sign a dict and return the signature as a base64 string."""
    signature = private_key.sign(canonical_json(payload))
    return base64.b64encode(signature).decode("ascii")


def verify_payload(payload, signature_b64, public_key):
    """Return True if the signature matches the payload, otherwise False."""
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        public_key.verify(signature, canonical_json(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
