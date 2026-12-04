"""Find where a short link leads WITHOUT opening the page.

Fetching user-supplied addresses is dangerous (SSRF: tricking our server into
calling its own internal network), so:
  * only links on known shortener domains are requested
  * only ports 80/443, only public IP addresses
  * we connect to the exact IP we checked (prevents DNS rebinding)
  * HEAD requests only, no automatic redirects, strict hop and time limits
"""
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

from ..detector.extractor import parse_url
from ..detector.knowledge import SHORTENERS

MAX_HOPS = 3


def public_ip(host, port):
    """Resolve host; return an IP only if every address it has is public."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        addresses = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    except (OSError, ValueError, UnicodeError):
        return None
    if not addresses or not all(a.is_global and not a.is_multicast for a in addresses):
        return None
    return str(addresses[0])


def _head_location(url, timeout):
    parts = urlsplit(url)
    https = parts.scheme == "https"
    port = parts.port or (443 if https else 80)
    if port not in (80, 443) or not parts.hostname:
        return None
    ip = public_ip(parts.hostname, port)
    if ip is None:
        return None
    options = {"timeout": timeout, "retries": False}
    if https:
        pool = urllib3.HTTPSConnectionPool(
            ip, port, server_hostname=parts.hostname, assert_hostname=parts.hostname,
            cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(), **options,
        )
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, **options)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    with pool:
        response = pool.request(
            "HEAD", target, redirect=False, assert_same_host=False,
            headers={"Host": parts.hostname, "User-Agent": "PhishGuard-LinkChecker/1.0"},
        )
    if response.status in (301, 302, 303, 307, 308):
        return response.headers.get("Location")
    return None


class Expander:
    """Shares one time budget across all links of a message."""

    def __init__(self, budget_seconds=6.0):
        self.deadline = time.monotonic() + budget_seconds

    def __call__(self, parsed):
        if parsed.host not in SHORTENERS or parsed.has_userinfo:
            return None
        current = parsed.url
        for _ in range(MAX_HOPS):
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                location = _head_location(current, min(2.5, remaining))
                if not location:
                    break
                current = urljoin(current, location)
                step = parse_url(current)
            except (urllib3.exceptions.HTTPError, OSError, ValueError, UnicodeError):
                break
            # stop once we leave shortener-land: never contact the destination
            if step is None or step.host not in SHORTENERS:
                break
        return current if current != parsed.url else None
