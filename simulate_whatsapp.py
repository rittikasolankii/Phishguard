"""Chat with the bot from your terminal, without Twilio or a phone.

Start the server first (python run.py), then:  python scripts/simulate_whatsapp.py
Requests are signed with TWILIO_AUTH_TOKEN exactly as Twilio would sign them.
"""
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import requests
from twilio.request_validator import RequestValidator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import Config  # noqa: E402

LOCAL = "http://127.0.0.1:5000/webhook/whatsapp"


def send(text):
    data = {"From": "whatsapp:+910000000000", "Body": text, "NumMedia": "0"}
    headers = {}
    if Config.TWILIO_AUTH_TOKEN:
        signed_url = (Config.PUBLIC_BASE_URL + "/webhook/whatsapp") if Config.PUBLIC_BASE_URL else LOCAL
        headers["X-Twilio-Signature"] = RequestValidator(
            Config.TWILIO_AUTH_TOKEN).compute_signature(signed_url, data)
    response = requests.post(LOCAL, data=data, headers=headers, timeout=20)
    if response.status_code == 403:
        return "403 Forbidden: set ALLOW_UNSIGNED_WEBHOOK=true in .env for local testing, then restart."
    response.raise_for_status()
    return ET.fromstring(response.text).findtext("Message", default="(no reply)")


if __name__ == "__main__":
    print("Type a message (Ctrl+C to quit)")
    try:
        while True:
            print("\nBot:\n" + send(input("\nYou: ")))
    except (KeyboardInterrupt, EOFError):
        print()
    except requests.ConnectionError:
        print("Server is not running. Start it with: python run.py")
