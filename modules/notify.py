#!/usr/bin/env python3

import json
import sys
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

CONFIG = Path("/etc/wazuh-auditor/telegram.json")


def notify(component, message, severity="INFO"):

    cfg = json.loads(CONFIG.read_text())

    timestamp = datetime.now().astimezone().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    text = (
        f"WAZUH AUTOMATION | {component}\n"
        f"Status: {severity}\n"
        f"Data: {timestamp}\n\n"
        f"{message}\n\n"
        "Bieżąca praca i historia: http://192.0.2.15:8788/\n"
        "Pełne sprawozdania: codziennie 08:00 i 20:00."
    )

    url = (
        "https://api.telegram.org/bot"
        + cfg["bot_token"]
        + "/sendMessage"
    )

    payload = {
        "chat_id": cfg["chat_id"],
        "text": text[:4000],
        "disable_web_page_preview": True
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            result = json.load(r)

        if not result.get("ok"):
            print("Telegram rejected message")
            return False

        print("Telegram notification: OK")
        return True

    except urllib.error.HTTPError as e:
        print("Telegram HTTP error:", e.code)
        return False

    except Exception as e:
        print("Telegram error:", type(e).__name__)
        return False


if __name__ == "__main__":

    if len(sys.argv) < 4:
        sys.exit("Usage: notify.py COMPONENT SEVERITY MESSAGE")

    success = notify(
        sys.argv[1],
        " ".join(sys.argv[3:]),
        sys.argv[2]
    )

    sys.exit(0 if success else 1)
