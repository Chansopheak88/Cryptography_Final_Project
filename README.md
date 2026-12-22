# Telegram File Security Monitor with Cryptographic Integrity Verification

## Description

A Python-based security project that monitors incoming Telegram files, calculates SHA-256 hashes, checks files against malware intelligence sources, and generates digitally signed verification receipts using Ed25519.

## Features

- Automatic Telegram incoming file monitoring.
- Temporary file retrieval and SHA-256 hashing.
- Local SQLite threat database lookup.
- MalwareBazaar hash lookup.
- VirusTotal integration planned as a future fallback.
- Ed25519-signed JSON verification receipts.
- Offline receipt verification.
- Automated tests using pytest.

## Malware Lookup Strategy

The project follows a layered lookup design:

1. **Local Threat Database:** Checks known file hashes locally.
2. **MalwareBazaar:** Queries external malware intelligence if no local match is found.
3. **VirusTotal:** Planned as an additional fallback if neither previous source provides a result. This integration is not yet implemented.

## Technologies

- Python 3.11+
- Telethon
- FastAPI
- SQLite
- MalwareBazaar API
- VirusTotal API (planned)
- SHA-256
- Ed25519
- pytest

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd YOUR_PROJECT_FOLDER
```

Create and activate a virtual environment:

```bash
python -m venv .venv
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Generate Ed25519 keys:

```bash
python scripts/gen_keys.py
```

Configure the required Telegram and MalwareBazaar credentials using environment variables or a `.env` file.

## Running the Application

Start the API server:

```bash
python -m uvicorn app.main:app --port 8000
```

Open another terminal and start the Telegram listener:

```bash
python -m desktop.telegram_telethon
```

On the first run, authenticate using your Telegram account.

## Example API Tests

### 1. Local Database Detection

Submit the EICAR SHA-256 hash:

```bash
curl.exe -X POST http://127.0.0.1:8000/v1/lookup -H "Content-Type: application/json" -d "{\"sha256\":\"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\",\"file_name\":\"eicar.com\"}"
```

Expected result:

- Verdict: `KNOWN_MALICIOUS`
- Source: `local_db`

MalwareBazaar returned `hash_not_found` for this hash, but the local database recognized it.

### 2. MalwareBazaar Detection

Submit a hash identified by MalwareBazaar:

```bash
curl.exe -X POST http://127.0.0.1:8000/v1/lookup -H "Content-Type: application/json" -d "{\"sha256\":\"25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844\",\"file_name\":\"test.exe\"}"
```

Observed result:

- Verdict: `KNOWN_MALICIOUS`
- Source: `malwarebazaar`
- Summary: MalwareBazaar: Loki (exe)

Both API responses include an Ed25519 digital signature.

## Offline Receipt Verification

Verify a signed receipt:

```bash
python tools/verify_receipt.py receipts/receipt.json
```

Verify against the original file:

```bash
python tools/verify_receipt.py receipts/receipt.json --file path/to/file
```

Run automated tests:

```bash
pytest
```

The project reported 29 passing automated tests.

## Test Limitations

- VirusTotal API integration is not yet implemented.
- Telegram authentication and message monitoring require testing with a real Telegram account.
- Automated test results cover the components included in the test suite.

## Project Structure

```text
project/
├── app/
│   └── core/
│       ├── crypto.py
│       └── receipt.py
├── desktop/
│   ├── hasher.py
│   ├── telegram_telethon.py
│   ├── file_checker.py
│   └── api_client.py
├── scripts/
│   └── gen_keys.py
├── tools/
│   └── verify_receipt.py
├── tests/
├── keys/
├── receipts/
├── data/
├── requirements.txt
└── README.md
```

*This shows the main components; additional files may exist.*

## Security Notes

- Never commit `keys/private.pem`.
- Never commit Telegram session files or API credentials.
- Use environment variables or `.env` for secrets.
- File contents are not uploaded to the hash lookup API; SHA-256 hashes are used for lookup.
- `NOT_FOUND` does not guarantee that a file is safe.
- EICAR is a harmless antivirus test file.
- VirusTotal integration is planned but not yet implemented.

## Version

Final submission: `v1.0-final`