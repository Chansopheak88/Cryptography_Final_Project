"""Telegram ingestion with Telethon (pure Python, no TDLib needed).

Run from the project root:
    python -m desktop.telegram_telethon

First run asks for your phone number, the login code, and your 2FA password if you have one.
The session is saved in data/telegram.session (keep it private, it is in .gitignore).
"""

import asyncio
import os
import shutil
import sys
import tempfile
from pathlib import Path

from telethon import TelegramClient, events

from app import config
from desktop.file_checker import process_file

ROOT = config.ROOT
TEMP_ROOT = ROOT / "data" / "tmp"          # exclude this folder in Defender for the demo
SESSION_PATH = str(ROOT / "data" / "telegram")
MAX_DOWNLOAD_MB = int(os.getenv("MAX_DOWNLOAD_MB", "100"))


def make_client():
    api_id = os.getenv("TELEGRAM_API_ID", "").strip()
    api_hash = os.getenv("TELEGRAM_API_HASH", "").strip()
    if not api_id.isdigit() or api_hash == "" or api_hash.startswith("your_"):
        print("Set TELEGRAM_API_ID (numbers only) and TELEGRAM_API_HASH in .env first.")
        sys.exit(1)
    return TelegramClient(SESSION_PATH, int(api_id), api_hash)


async def chat_name(event):
    chat = await event.get_chat()
    name = getattr(chat, "title", None)
    if name is None:
        first = getattr(chat, "first_name", "") or ""
        last = getattr(chat, "last_name", "") or ""
        name = (first + " " + last).strip() or "unknown chat"
    return name


async def on_new_message(event):
    if event.message.document is None:
        return  # no file attachment (plain text, photo, etc.)

    file_name = event.file.name or "unnamed_file"
    file_size = event.file.size or 0
    sender = await chat_name(event)
    print("\n[NEW FILE] " + file_name + " | " + str(file_size) + " bytes | from: " + sender)

    if file_size > MAX_DOWNLOAD_MB * 1024 * 1024:
        print("  skipped: larger than " + str(MAX_DOWNLOAD_MB) + " MB (UNVERIFIED)")
        return

    TEMP_ROOT.mkdir(parents=True, exist_ok=True)
    temp_folder = tempfile.mkdtemp(prefix="dl_", dir=str(TEMP_ROOT))
    try:
        downloaded_path = await event.download_media(file=temp_folder)
        print("  temp path: " + str(downloaded_path))
        if downloaded_path is None:
            print("  download failed -> UNVERIFIED")
            return

        # hashing and the HTTP call are blocking, so run them in a worker thread
        result = await asyncio.to_thread(process_file, downloaded_path, file_name)
    except Exception as e:  # keep the listener alive whatever happens
        print("  error: " + str(e))
        return
    finally:
        shutil.rmtree(temp_folder, ignore_errors=True)  # temp cleanup, always

    print("  sha256:  " + str(result["sha256"]))
    print("  verdict: " + result["verdict"] + "  (source: " + result["source"] + ")")
    print("  summary: " + result["summary"])
    if result["receipt_path"]:
        print("  receipt: " + result["receipt_path"])


async def main():
    client = make_client()
    client.add_event_handler(on_new_message, events.NewMessage(incoming=True))
    await client.start()  # asks for phone / code / 2FA the first time
    me = await client.get_me()
    print("Logged in as " + (me.first_name or "unknown") + ". Waiting for incoming files... (Ctrl+C to stop)")
    await client.run_until_disconnected()


if __name__ == "__main__":
    # Khmer or emoji file names would crash a default Windows console
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
