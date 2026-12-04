"""Database tables. See docs/DATABASE.md for the ER diagram."""
from datetime import datetime, timezone

from .extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    """A WhatsApp sender. Only a keyed hash of the phone number is stored."""
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    phone_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    first_seen = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    scan_count = db.Column(db.Integer, default=0, nullable=False)

    scans = db.relationship("Scan", back_populates="user")


class Scan(db.Model):
    """One checked message. The message text itself is never stored."""
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    source = db.Column(db.String(16), nullable=False)          # web | api | whatsapp
    verdict = db.Column(db.String(16), nullable=False, index=True)
    score = db.Column(db.Integer, nullable=False)
    message_flags = db.Column(db.JSON, default=list, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = db.relationship("User", back_populates="scans")
    urls = db.relationship("ScannedURL", back_populates="scan", cascade="all, delete-orphan")


class ScannedURL(db.Model):
    __tablename__ = "scanned_urls"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)
    url = db.Column(db.String(2048), nullable=False)           # query values redacted
    domain = db.Column(db.String(255), nullable=False, index=True)
    verdict = db.Column(db.String(16), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    reasons = db.Column(db.JSON, default=list, nullable=False)
    final_url = db.Column(db.String(2048))                     # where a short link led

    scan = db.relationship("Scan", back_populates="urls")


class DomainListEntry(db.Model):
    """Admin-managed blocklist and allowlist."""
    __tablename__ = "domain_lists"
    __table_args__ = (
        db.CheckConstraint("list_type IN ('block', 'allow')", name="ck_list_type"),
    )

    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(255), unique=True, nullable=False, index=True)
    list_type = db.Column(db.String(8), nullable=False)
    reason = db.Column(db.String(255), default="", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class Report(db.Model):
    """A user saying 'this link is a scam'. An admin reviews it."""
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    url = db.Column(db.String(2048), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    status = db.Column(db.String(16), default="pending", nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
