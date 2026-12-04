"""Find links in a chat message and break them into parts."""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .knowledge import FREE_HOSTING, MULTI_SUFFIXES, RISKY_TLDS

MAX_URLS = 5
MAX_URL_LENGTH = 2000

# TLDs recognised when a link is written without http:// (e.g. "sbi-kyc.xyz/login")
_BARE_TLDS = sorted(
    {"com", "in", "net", "org", "co", "io", "info", "biz", "online", "site", "app",
     "live", "shop", "store", "me", "ly", "gy", "gl", "gle", "sbi", "ru", "cn",
     "uk", "de", "us", "dev", "page", "pro", "vip", "club", "at", "cc", "gd", "id"}
    | RISKY_TLDS,
    key=len, reverse=True,
)

_URL_RE = re.compile(
    r"(?:(?:https?|ftp)://[^\s<>\"']+)"
    r"|(?:(?<![@\w.\-/])(?:www\.)?(?:[\w\-]+\.)+(?:" + "|".join(_BARE_TLDS) + r")"
    r"(?![\w\-@])(?:\.(?!\w))?(?::\d{1,5})?(?:[/?#][^\s<>\"']*)?)",
    re.IGNORECASE,
)


@dataclass
class ParsedURL:
    original: str
    url: str          # normalised, always has a scheme
    scheme: str
    host: str         # lower case, no port, no trailing dot
    port: int | None
    path: str
    query: str
    has_userinfo: bool
    is_ip: bool
    suffix: str       # e.g. "co.in"
    domain: str       # registrable domain, e.g. "sbi.co.in"
    label: str        # e.g. "sbi"
    subdomain: str


def refang(text):
    """Undo common ways of writing a link so it is not clickable."""
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    return text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def extract_urls(text):
    found = []
    for match in _URL_RE.finditer(refang(text or "")):
        url = match.group(0).rstrip(".,;:!?)]}*_~।")
        if url and len(url) <= MAX_URL_LENGTH and url not in found:
            found.append(url)
    return found


def _split_domain(host):
    parts = host.split(".")
    if len(parts) < 2:
        return "", host, host, ""
    last_two = ".".join(parts[-2:])
    take = 2 if len(parts) > 2 and (last_two in MULTI_SUFFIXES or last_two in FREE_HOSTING) else 1
    suffix = ".".join(parts[-take:])
    label = parts[-take - 1]
    return suffix, f"{label}.{suffix}", label, ".".join(parts[:-take - 1])


def _looks_like_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # browsers also accept 3232235777 or 0xC0.0xA8.0.1
        return bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host))


def parse_url(raw):
    """Return a ParsedURL, or None if the text is not a usable web link."""
    candidate = refang(raw.strip()).replace("\\", "/")   # browsers treat \ as /
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", candidate):
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https", "ftp"} or not host or len(host) > 253:
        return None

    is_ip = _looks_like_ip(host)
    suffix, domain, label, subdomain = ("", host, host, "") if is_ip else _split_domain(host)
    return ParsedURL(
        original=raw, url=candidate, scheme=parts.scheme.lower(), host=host, port=port,
        path=parts.path, query=parts.query, has_userinfo="@" in parts.netloc,
        is_ip=is_ip, suffix=suffix, domain=domain, label=label, subdomain=subdomain,
    )


def redact_url(url):
    """Remove logins, fragments and query values before saving (they may hold secrets)."""
    parsed = parse_url(url)
    if parsed is None:
        return url[:200]
    parts = urlsplit(parsed.url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    query = urlencode([(k, "***") for k, _ in parse_qsl(parts.query, keep_blank_values=True)], safe="*")
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))[:2048]


def defang(url):
    """Make a link non-clickable so nobody taps it by mistake."""
    return re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE).replace(".", "[.]")
