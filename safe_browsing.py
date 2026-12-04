"""Optional lookup against Google Safe Browsing v5 (urls.search).

Free for NON-COMMERCIAL use only. The checked URLs are sent to Google.
"""
import logging

import requests

log = logging.getLogger(__name__)
ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"


def _bare(url):
    return url.split("://", 1)[-1].rstrip("/").lower()


def lookup(urls, api_key, timeout=3):
    """Return ({url: [threat types]}, ok). Never raises."""
    if not api_key or not urls:
        return {}, True
    try:
        response = requests.get(
            ENDPOINT,
            params=[("urls", u) for u in urls[:50]] + [("alt", "json")],
            headers={"X-Goog-Api-Key": api_key},   # keeps the key out of URLs and logs
            timeout=timeout,
        )
        response.raise_for_status()
        threats = response.json().get("threats", [])
    except (requests.RequestException, ValueError, AttributeError) as error:
        log.warning("Safe Browsing lookup failed: %s", type(error).__name__)
        return {}, False

    # Google may return a shorter "expression" of the URL, e.g. just host/path.
    result = {}
    for threat in threats:
        flagged = _bare(threat.get("url", ""))
        for url in urls:
            if flagged and (_bare(url) == flagged or _bare(url).startswith(flagged + "/")
                            or _bare(url).split("/")[0].endswith("." + flagged)):
                result.setdefault(url, []).extend(threat.get("threatTypes", []))
    return result, True
