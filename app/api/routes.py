from functools import lru_cache

from fastapi import APIRouter

from app import config
from app.api.schemas import LookupRequest
from app.core.crypto import load_private_key, load_public_key
from app.db.connection import get_connection
from app.lookup.pipeline import run_lookup

router = APIRouter()


@lru_cache(maxsize=1)
def get_keys():
    """Load the signing keys once. Returns (private_key, public_key)."""
    try:
        private_key = load_private_key(config.get_private_key_path())
        public_key = load_public_key(config.get_public_key_path())
    except FileNotFoundError as e:
        raise RuntimeError("Key file missing (" + str(e) + "). Run: python scripts/gen_keys.py")
    return private_key, public_key


@router.post("/v1/lookup")
def lookup(request: LookupRequest):
    private_key, public_key = get_keys()
    conn = get_connection()
    try:
        return run_lookup(request.sha256, request.file_name, conn, private_key, public_key)
    finally:
        conn.close()
