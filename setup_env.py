"""Create .env with a random secret key and admin password."""
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    target = ROOT / ".env"
    if target.exists():
        print(".env already exists; nothing changed.")
        return
    password = secrets.token_urlsafe(12)
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    text = text.replace("SECRET_KEY=", f"SECRET_KEY={secrets.token_hex(32)}", 1)
    text = text.replace("ADMIN_PASSWORD=", f"ADMIN_PASSWORD={password}", 1)
    target.write_text(text, encoding="utf-8")
    print(f"Created .env\nDashboard login ->  user: admin   password: {password}")


if __name__ == "__main__":
    main()
