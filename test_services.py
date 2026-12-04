"""Network-facing code, tested with fakes."""
import pytest
import requests

from app.detector.extractor import parse_url
from app.services import safe_browsing, unshortener


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1"])
def test_private_addresses_are_refused(host):
    assert unshortener.public_ip(host, 80) is None


def test_only_known_shorteners_are_contacted(monkeypatch):
    calls = []
    monkeypatch.setattr(unshortener, "_head_location", lambda url, t: calls.append(url))
    assert unshortener.Expander()(parse_url("http://evil.xyz")) is None
    assert calls == []


def test_expander_stops_at_destination(monkeypatch):
    calls = []

    def fake(url, timeout):
        calls.append(url)
        return "http://final-site.com/page"

    monkeypatch.setattr(unshortener, "_head_location", fake)
    assert unshortener.Expander()(parse_url("https://bit.ly/x")) == "http://final-site.com/page"
    assert len(calls) == 1                    # destination itself was never requested


class FakeResponse:
    def raise_for_status(self):
        pass

    def json(self):
        return {"threats": [{"url": "bad.example/", "threatTypes": ["MALWARE"]}]}


def test_safe_browsing_match(monkeypatch):
    monkeypatch.setattr(safe_browsing.requests, "get", lambda *a, **k: FakeResponse())
    found, ok = safe_browsing.lookup(["http://bad.example/x"], "key")
    assert ok and found == {"http://bad.example/x": ["MALWARE"]}


def test_safe_browsing_failure_is_reported(monkeypatch):
    def boom(*args, **kwargs):
        raise requests.ConnectionError

    monkeypatch.setattr(safe_browsing.requests, "get", boom)
    assert safe_browsing.lookup(["http://a.com"], "key") == ({}, False)
