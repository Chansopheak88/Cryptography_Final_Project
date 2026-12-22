"""Generate an Ed25519 keypair and save it as PEM files.

Usage (from the project root):
    python scripts/gen_keys.py
    python scripts/gen_keys.py --force     # overwrite existing keys
"""

import argparse
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRIVATE_PATH = os.path.join("keys", "private.pem")
PUBLIC_PATH = os.path.join("keys", "public.pem")


def main():
    parser = argparse.ArgumentParser(description="Generate an Ed25519 keypair.")
    parser.add_argument("--force", action="store_true", help="overwrite existing keys")
    args = parser.parse_args()

    if (os.path.exists(PRIVATE_PATH) or os.path.exists(PUBLIC_PATH)) and not args.force:
        print("Keys already exist. Use --force to overwrite them.")
        return 1

    os.makedirs("keys", exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(PRIVATE_PATH, "wb") as f:
        f.write(private_pem)
    with open(PUBLIC_PATH, "wb") as f:
        f.write(public_pem)

    print("Saved private key:", PRIVATE_PATH, "(keep this secret, never commit it)")
    print("Saved public key: ", PUBLIC_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
