"""Rate limiting, admin login and CSRF protection."""
import hmac
import secrets
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Response, abort, current_app, request, session


class RateLimiter:
    """Sliding one-minute window, kept in memory (per server process)."""

    def __init__(self):
        self.hits = defaultdict(deque)

    def _window(self, key, now):
        if len(self.hits) > 10_000:
            self.hits.clear()
        window = self.hits[key]
        while window and now - window[0] > 60:
            window.popleft()
        return window

    def full(self, key, limit, now=None):
        now = time.monotonic() if now is None else now
        return len(self._window(key, now)) >= limit

    def allow(self, key, limit, now=None):
        """Record one hit unless the limit is already reached."""
        now = time.monotonic() if now is None else now
        if self.full(key, limit, now):
            return False
        self._window(key, now).append(now)
        return True


def check_rate(key):
    limiter = current_app.extensions["rate_limiter"]
    return limiter.allow(key, current_app.config["RATE_LIMIT_PER_MINUTE"])


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        password = current_app.config["ADMIN_PASSWORD"]
        if not password:
            abort(403, "Admin area is disabled. Set ADMIN_PASSWORD in .env.")
        limiter = current_app.extensions["rate_limiter"]
        key = f"badlogin:{request.remote_addr}"
        if limiter.full(key, 5):          # 5 wrong passwords per minute
            abort(429)
        auth = request.authorization
        valid = (
            auth is not None
            and hmac.compare_digest((auth.username or "").encode(),
                                    current_app.config["ADMIN_USERNAME"].encode())
            and hmac.compare_digest((auth.password or "").encode(), password.encode())
        )
        if not valid:
            if auth is not None:
                limiter.allow(key, 5)
            return Response("Login required", 401,
                            {"WWW-Authenticate": 'Basic realm="PhishGuard admin"'})
        return view(*args, **kwargs)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def verify_csrf():
    sent = request.form.get("csrf", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
        abort(400, "Form expired. Reload the page and try again.")
