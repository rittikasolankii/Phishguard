"""Combines every signal into a score (0-100) and a verdict."""
from dataclasses import dataclass, field

from .extractor import MAX_URLS, extract_urls, parse_url
from .message_rules import analyse_message
from .ml_model import phishing_probability
from .url_rules import analyse_structure, is_official, is_trusted

LOW, SUSPICIOUS, DANGEROUS = "LOW_RISK", "SUSPICIOUS", "DANGEROUS"


def verdict_for(score):
    if score >= 60:
        return DANGEROUS
    return SUSPICIOUS if score >= 30 else LOW


@dataclass
class URLResult:
    url: str
    domain: str
    score: int
    verdict: str
    reasons: list
    final_url: str | None = None
    trusted: bool = False


@dataclass
class ScanResult:
    score: int
    verdict: str
    urls: list = field(default_factory=list)
    message_reasons: list = field(default_factory=list)
    skipped_urls: int = 0
    notes: list = field(default_factory=list)


def _matches(host, domains):
    """Does host equal, or sit under, any domain in the set?"""
    return any(host == d or host.endswith("." + d) for d in domains)


def analyse_url(raw, *, blocklist=frozenset(), allowlist=frozenset(), intel=None,
                expander=None, model_path=None):
    parsed = parse_url(raw)
    if parsed is None:
        return URLResult(raw, "", 40, SUSPICIOUS, ["Link is malformed or uses an unusual format"])

    final = expander(parsed) if expander else None
    target = parse_url(final) if final else None
    chain = [parsed] + ([target] if target else [])
    intel = intel or {}

    reasons, score = [], 0
    for item in chain:
        findings = analyse_structure(item)
        item_score = sum(points for points, _ in findings)
        item_reasons = [reason for _, reason in findings]

        probability = None if is_trusted(item) else phishing_probability(item, model_path)
        if probability is not None and probability >= 0.7:
            item_score = max(item_score, round(0.6 * item_score + 0.4 * probability * 100))
            item_reasons.append(f"Machine-learning model rates it risky ({probability:.0%})")

        score = max(score, item_score)
        reasons += [r for r in item_reasons if r not in reasons]

    threats = sorted({t for item in chain for t in intel.get(item.url, [])})
    if _matches(parsed.host, blocklist) or (target and _matches(target.host, blocklist)):
        score, reasons = 100, ["This website is on the blocklist"] + reasons
    elif threats:
        names = ", ".join(t.replace("_", " ").lower() for t in threats)
        score, reasons = 100, [f"Google Safe Browsing flags it: {names}"] + reasons
    elif _matches(parsed.host, allowlist) and not target and not parsed.has_userinfo:
        score, reasons = 0, ["This website is on the allowlist"]

    score = min(100, score)
    return URLResult(
        url=raw, domain=parsed.host, score=score, verdict=verdict_for(score), reasons=reasons,
        final_url=final, trusted=is_official(parsed) and not target,
    )


def analyse(text, **options):
    """Analyse a whole chat message (or a single pasted link)."""
    found = extract_urls(text)
    if not found and text and " " not in text.strip() and "." in text:
        found = [text.strip()]           # a lone link with a less common ending
    urls = [analyse_url(u, **options) for u in found[:MAX_URLS]]
    findings = analyse_message(text)
    message_score = min(100, sum(points for points, _ in findings))

    if urls:
        # A scammy story makes a link riskier, less so if every link is official.
        weight = 0.3 if all(u.trusted for u in urls) else 0.6
        score = min(100, round(max(u.score for u in urls) + weight * message_score))
    else:
        score = message_score

    return ScanResult(
        score=score, verdict=verdict_for(score), urls=urls,
        message_reasons=[reason for _, reason in findings],
        skipped_urls=max(0, len(found) - MAX_URLS),
    )
