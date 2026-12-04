import pytest

from app.detector.engine import DANGEROUS, LOW, SUSPICIOUS, analyse
from app.detector.extractor import defang, extract_urls, parse_url, redact_url


@pytest.mark.parametrize("text, expected", [
    ("visit http://a.com/x.", ["http://a.com/x"]),
    ("open sbi-kyc.xyz/login now", ["sbi-kyc.xyz/login"]),
    ("hxxp://bad[.]top/a", ["http://bad.top/a"]),
    ("go to www.google.com, please", ["www.google.com"]),
    ("mail me at tina@gmail.com", []),
    ("see file.txt e.g. this", []),
])
def test_extract_urls(text, expected):
    assert extract_urls(text) == expected


def test_registrable_domain():
    assert parse_url("https://retail.onlinesbi.sbi/x").domain == "onlinesbi.sbi"
    assert parse_url("https://a.b.example.co.in").domain == "example.co.in"


def test_backslash_trick_is_read_like_a_browser():
    assert parse_url("https://evil.xyz\\@google.com").host == "evil.xyz"


@pytest.mark.parametrize("url", [
    "http://sbi-kyc-update.xyz/login",
    "http://paypa1.com/verify",
    "http://192.168.10.5/bank/verify",
    "https://google.com@evil.top/login",
    "http://free-gift-reward.tk/claim.apk",
])
def test_obvious_phishing_is_dangerous(url):
    assert analyse(url).verdict == DANGEROUS


@pytest.mark.parametrize("url", [
    "https://www.google.com", "https://www.onlinesbi.sbi", "https://retail.sbi.bank.in/login",
    "https://www.amazon.in/orders", "https://en.wikipedia.org/wiki/Phishing",
    "https://www.pineapple.com", "https://incometax.gov.in",
])
def test_normal_sites_are_low_risk(url):
    assert analyse(url).verdict == LOW


def test_short_link_is_suspicious():
    assert analyse("https://bit.ly/3abcd").verdict == SUSPICIOUS


def test_job_scam_with_whatsapp_chat_link():
    result = analyse("Part time job! Earn Rs 5000 per day https://wa.me/919800000000")
    assert result.verdict == SUSPICIOUS


def test_scam_text_without_link():
    result = analyse("Congratulations! You have won a lottery. Share your OTP immediately")
    assert result.verdict == DANGEROUS and not result.urls


def test_bank_safety_notice_is_not_flagged():
    assert analyse("Never share your OTP or PIN with anyone.").score == 0


def test_blocklist_allowlist_and_threat_intel():
    url = "https://harmless-name.com"
    assert analyse(url, blocklist={"harmless-name.com"}).score == 100
    assert analyse("http://my-own-site.xyz", allowlist={"my-own-site.xyz"}).score == 0
    assert analyse(url, intel={url: ["SOCIAL_ENGINEERING"]}).score == 100


def test_expanded_destination_is_checked():
    result = analyse("https://bit.ly/x", expander=lambda p: "http://paytm-kyc.top/login")
    assert result.verdict == DANGEROUS and result.urls[0].final_url


def test_extra_links_are_reported_not_hidden():
    text = " ".join(f"http://site{i}.com" for i in range(7))
    assert analyse(text).skipped_urls == 2


def test_redact_and_defang():
    assert redact_url("https://u:p@a.com/x?token=abc#f") == "https://a.com/x?token=***"
    assert defang("http://a.com") == "hxxp://a[.]com"
