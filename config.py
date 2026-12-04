"""All settings come from environment variables (or a local .env file)."""
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _flag(name, default="false"):
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL") or (
        f"sqlite:///{BASE_DIR / 'data' / 'phishguard.db'}"
    )
    MAX_CONTENT_LENGTH = 64 * 1024          # reject huge request bodies
    SESSION_COOKIE_SAMESITE = "Lax"

    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

    TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
    PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
    ALLOW_UNSIGNED_WEBHOOK = _flag("ALLOW_UNSIGNED_WEBHOOK")

    SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY", "")
    EXPAND_SHORT_LINKS = _flag("EXPAND_SHORT_LINKS", "true")

    MODEL_PATH = os.getenv("MODEL_PATH") or str(BASE_DIR / "data" / "model.joblib")
    RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "15"))
