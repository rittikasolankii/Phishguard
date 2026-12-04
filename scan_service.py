"""Runs a scan with the app's settings and records it in the database."""
import hashlib
import hmac

from flask import current_app

from ..detector import knowledge as kb
from ..detector.engine import analyse
from ..detector.extractor import extract_urls, parse_url, redact_url
from ..extensions import db
from ..models import DomainListEntry, Report, Scan, ScannedURL, User, utcnow
from . import safe_browsing
from .unshortener import Expander

MAX_TEXT = 4000


def hash_phone(phone):
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, phone.encode(), hashlib.sha256).hexdigest()


def get_user(phone):
    digest = hash_phone(phone)
    user = User.query.filter_by(phone_hash=digest).first()
    if user is None:
        user = User(phone_hash=digest, scan_count=0)
        db.session.add(user)
    user.last_seen = utcnow()
    return user


def run_scan(text, source, user=None):
    config = current_app.config
    text = (text or "")[:MAX_TEXT]
    entries = DomainListEntry.query.all()
    expander = Expander() if config["EXPAND_SHORT_LINKS"] else None

    parsed = [p for p in map(parse_url, extract_urls(text)[:5]) if p]
    intel, intel_ok = safe_browsing.lookup([p.url for p in parsed], config["SAFE_BROWSING_API_KEY"])

    result = analyse(
        text,
        blocklist=frozenset(e.domain for e in entries if e.list_type == "block"),
        allowlist=frozenset(e.domain for e in entries if e.list_type == "allow"),
        intel=intel, expander=expander, model_path=config["MODEL_PATH"],
    )
    if parsed and not intel_ok:
        result.notes.append("Online threat database was unreachable; result uses local checks only.")

    if user is not None:
        user.scan_count += 1
    scan = Scan(
        user=user, source=source, verdict=result.verdict, score=result.score,
        message_flags=result.message_reasons,
        urls=[ScannedURL(
            url=redact_url(u.url), domain=u.domain[:255], verdict=u.verdict, score=u.score,
            reasons=u.reasons, final_url=redact_url(u.final_url) if u.final_url else None,
        ) for u in result.urls],
    )
    db.session.add(scan)
    db.session.commit()
    return result


def file_report(raw_url, user=None):
    """Save a community report. Returns False if the text is not a link."""
    found = extract_urls(raw_url) or [raw_url.strip()]
    parsed = parse_url(found[0]) if found[0] and "." in found[0] and " " not in found[0] else None
    if parsed is None:
        return False
    user_id = user.id if user else None
    duplicate = Report.query.filter_by(
        domain=parsed.host, status="pending", user_id=user_id).first()
    if duplicate is None:
        db.session.add(Report(url=redact_url(parsed.url), domain=parsed.host, user_id=user_id))
    db.session.commit()
    return True


def can_blocklist(host):
    """Refuse to block shared or official sites because one page was reported."""
    parsed = parse_url(host)
    if parsed is None:
        return False
    shared = host in kb.SHORTENERS | kb.USER_CONTENT_HOSTS | kb.FREE_HOSTING
    official = parsed.domain in kb.TRUSTED_DOMAINS or parsed.suffix in kb.TRUSTED_SUFFIXES
    return not (shared or official)


def review_report(report, confirm):
    """Admin decision. Returns a message describing what happened."""
    if not confirm:
        report.status = "rejected"
        message = "Report rejected."
    else:
        report.status = "confirmed"
        if not can_blocklist(report.domain):
            message = "Confirmed, but this is a shared or official site so it was not blocklisted."
        else:
            entry = DomainListEntry.query.filter_by(domain=report.domain).first()
            if entry is None:
                entry = DomainListEntry(domain=report.domain)
                db.session.add(entry)
            entry.list_type, entry.reason = "block", f"Confirmed report #{report.id}"
            message = f"{report.domain} added to the blocklist."
    db.session.commit()
    return message
