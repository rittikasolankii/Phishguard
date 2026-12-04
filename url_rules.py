"""Explainable checks on a single link. Each finding adds points and a reason."""
import re
from urllib.parse import unquote

from . import knowledge as kb
from .extractor import ParsedURL


def edit_distance(a, b):
    """Damerau-Levenshtein: insert, delete, replace or swap neighbours."""
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            best = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                best = min(best, prev2[j - 2] + 1)
            cur.append(best)
        prev2, prev = prev, cur
    return prev[-1]


def _unmask(text):
    """paypa1 -> paypal, arnazon -> amazon"""
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(str.maketrans("01345$", "oleass"))


def is_trusted(p: ParsedURL):
    return p.domain in kb.TRUSTED_DOMAINS or p.suffix in kb.TRUSTED_SUFFIXES


def is_official(p: ParsedURL):
    """Trusted AND controlled by the owner (not a short link, form or invite)."""
    return (is_trusted(p) and p.host not in kb.SHORTENERS | kb.USER_CONTENT_HOSTS
            and not p.host.endswith(kb.USER_CONTENT_SUFFIXES))


def find_lookalike(p: ParsedURL):
    """Typo-squatting: a domain name that is almost, but not quite, a brand."""
    for token in {p.label, *p.label.split("-")}:
        if token in kb.BRANDS:
            continue
        for brand in kb.BRANDS:
            if len(brand) < 5:
                continue
            if _unmask(token) == brand:
                return brand
            if len(token) >= 5 and token[0] == brand[0] and edit_distance(token, brand) == 1:
                return brand
    return None


def find_impersonation(p: ParsedURL):
    """A brand name appearing in a domain that the brand does not own."""
    tokens = [t for t in re.split(r"[.\-_]", f"{p.subdomain}.{p.label}") if t]
    for brand, official in kb.BRANDS.items():
        if p.domain in official:
            continue
        for token in tokens:
            joined_with_bait = any(token in (brand + w, w + brand) for w in kb.BAIT_WORDS)
            inside = brand in kb.DISTINCTIVE_BRANDS and brand in token
            if token == brand or joined_with_bait or inside:
                return brand
    return None


def analyse_structure(p: ParsedURL):
    """Return a list of (points, reason)."""
    findings = []
    add = lambda points, reason: findings.append((points, reason))
    trusted = is_trusted(p)
    path = unquote(p.path).lower()

    # --- checks that apply to every link ---
    if p.has_userinfo:
        add(45, "Uses the '@' trick: the real destination is the part after '@'")
    if p.is_ip:
        add(50, "Uses a raw IP address instead of a website name")
    if p.port not in (None, 80, 443):
        add(15, f"Uses an unusual port ({p.port})")
    if p.scheme != "https":
        add(10, "Does not use HTTPS")
    if path.rstrip("/").endswith(kb.DANGEROUS_EXTENSIONS):
        add(50, "Downloads an app or program file, a common way to install malware")
    if p.host in kb.SHORTENERS:
        add(30, "Shortened link that hides the real destination")
    if p.host in kb.USER_CONTENT_HOSTS or p.host.endswith(kb.USER_CONTENT_SUFFIXES):
        add(25, "Page, form or chat that anyone can create on a well-known platform")

    if trusted or p.is_ip or p.host in kb.SHORTENERS:
        return findings

    # --- checks only for unknown domains ---
    if "xn--" in p.host or not p.host.isascii():
        add(35, "Contains look-alike international characters")
    if "%" in p.host:
        add(20, "Website name is disguised with encoded characters")

    lookalike = find_lookalike(p)
    impersonated = None if lookalike else find_impersonation(p)
    if lookalike:
        add(55, f"Spelling closely imitates '{lookalike}'")
    elif impersonated:
        add(45, f"Mentions '{impersonated}' but is not its official website")
    elif any(len(b) >= 5 and b in path for b in kb.BRANDS):
        add(10, "Brand name appears in the page address, not the website name")

    if p.domain.split(".", 1)[-1] in kb.FREE_HOSTING:
        add(20, "Hosted on a free hosting service")
    if p.suffix.split(".")[-1] in kb.RISKY_TLDS:
        add(20, f"Ends in '.{p.suffix}', a low-cost ending often abused by scammers")
    if p.subdomain and len([s for s in p.subdomain.split(".") if s != "www"]) >= 3:
        add(15, "Unusually long chain of subdomains")
    if p.host.count("-") >= 2:
        add(10, "Many hyphens in the website name")

    words = set(re.split(r"[^a-z]+", f"{p.host}{path}".lower()))
    bait = sorted(words & (kb.BAIT_WORDS - {"help", "online", "care", "pay"}))
    if bait:
        add(min(20, 10 * len(bait)), "Bait words in the link: " + ", ".join(bait[:4]))
    if re.search(r"=(https?(://|%3a))", p.query, re.IGNORECASE):
        add(10, "Contains a hidden redirect to another address")
    if len(p.url) > 100:
        add(10, "Very long link")
    return findings
