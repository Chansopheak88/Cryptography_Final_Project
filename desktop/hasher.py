"""Chunked SHA-256 hashing for files (never loads the whole file in memory)."""

import hashlib

CHUNK_SIZE = 65536  # 64 KB


def hash_file(file_path, chunk_size=CHUNK_SIZE):
    """Return the SHA-256 of a file as a lowercase hex string."""
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha.update(chunk)
    return sha.hexdigest().lower()


def hash_bytes(data):
    """Return the SHA-256 of bytes as a lowercase hex string."""
    return hashlib.sha256(data).hexdigest().lower()
