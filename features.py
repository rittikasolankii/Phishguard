"""Numeric features for the optional machine-learning model."""
import math
from collections import Counter

from . import knowledge as kb
from .extractor import ParsedURL

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "dots_in_host", "hyphens_in_host",
    "digits_in_host", "digit_ratio", "host_entropy", "is_ip", "has_userinfo",
    "is_https", "is_shortener", "risky_tld", "bait_word_count", "query_length", "slash_count",
]


def _entropy(text):
    if not text:
        return 0.0
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in Counter(text).values())


def url_features(p: ParsedURL):
    lowered = p.url.lower()
    digits = sum(c.isdigit() for c in p.host)
    return [
        len(p.url), len(p.host), len(p.path), p.host.count("."), p.host.count("-"),
        digits, digits / max(1, len(p.host)), _entropy(p.host), int(p.is_ip),
        int(p.has_userinfo), int(p.scheme == "https"), int(p.host in kb.SHORTENERS),
        int(p.suffix.split(".")[-1] in kb.RISKY_TLDS),
        sum(word in lowered for word in kb.BAIT_WORDS), len(p.query), p.path.count("/"),
    ]
