"""Talks to the verification API. Only the SHA-256 and file name are sent, never the file."""

import os

import httpx

from app import config  # noqa: F401  (importing it loads the .env file)

TIMEOUT_SECONDS = 20


class ApiError(Exception):
    pass


def get_base_url():
    return os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


def lookup(sha256, file_name):
    """POST /v1/lookup and return the signed receipt dict."""
    try:
        response = httpx.post(
            get_base_url() + "/v1/lookup",
            json={"sha256": sha256, "file_name": file_name},
            timeout=TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as e:
        raise ApiError("Cannot reach verification API: " + str(e))

    if response.status_code != 200:
        raise ApiError("Verification API returned HTTP " + str(response.status_code))

    try:
        return response.json()
    except ValueError:
        raise ApiError("Verification API returned invalid JSON")
