"""Optional offline feeds and reputation lookups."""

from __future__ import annotations

import base64
import csv
from functools import lru_cache
import logging
from pathlib import Path
import threading
import time
from typing import Any

import requests

from detector.config import Settings, get_settings
from detector.features import ParsedURL
from detector.types import LayerResult

logger = logging.getLogger(__name__)
GOOGLE_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VIRUSTOTAL_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
MAX_RETRIES = 2
MAX_RETRY_DELAY = 4.0
MAX_ALLOWLIST_ENTRIES = 1_000_000


class RateLimiter:
    def __init__(
        self,
        interval_seconds: float,
        *,
        clock=time.monotonic,
        sleeper=time.sleep,
    ):
        self.interval_seconds = interval_seconds
        self.clock = clock
        self.sleeper = sleeper
        self._lock = threading.Lock()
        self._last_request = 0.0

    def wait(self) -> None:
        with self._lock:
            now = self.clock()
            delay = self.interval_seconds - (now - self._last_request)
            if delay > 0:
                self.sleeper(delay)
            self._last_request = self.clock()


_LIMITERS = {
    "google": RateLimiter(1.0),
    "virustotal": RateLimiter(15.0),
}


def _request_with_retry(
    method: str,
    url: str,
    *,
    limiter: RateLimiter,
    timeout: float,
    **kwargs: Any,
) -> requests.Response:
    last_error: Exception | None = None
    for attempt in range(MAX_RETRIES + 1):
        limiter.wait()
        try:
            response = requests.request(method, url, timeout=timeout, **kwargs)
        except requests.RequestException as error:
            last_error = error
            if attempt == MAX_RETRIES:
                raise
            time.sleep(min(MAX_RETRY_DELAY, 0.5 * (2**attempt)))
            continue
        if response.status_code == 429 or response.status_code >= 500:
            if attempt < MAX_RETRIES:
                retry_after = response.headers.get("Retry-After", "")
                try:
                    delay = min(MAX_RETRY_DELAY, max(0.0, float(retry_after)))
                except ValueError:
                    delay = min(MAX_RETRY_DELAY, 0.5 * (2**attempt))
                time.sleep(delay)
                continue
        response.raise_for_status()
        return response
    raise last_error or RuntimeError("Threat-intelligence request failed.")


def _feed_entries(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    entries: set[str] = set()
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.replace("hxxps://", "https://").replace("hxxp://", "http://")
        line = line.replace("[.]", ".")
        entries.add(line.lower().rstrip("/"))
    return entries


@lru_cache(maxsize=8)
def _load_allowlist(path_text: str, mtime: float) -> frozenset[str]:
    del mtime
    path = Path(path_text)
    if not path.is_file():
        return frozenset()
    domains: set[str] = set()
    with path.open(newline="", encoding="utf-8", errors="replace") as file:
        for row in csv.reader(file):
            if not row:
                continue
            value = row[-1].strip().lower().rstrip(".")
            if value and not value.startswith("#") and "." in value:
                domains.add(value)
            if len(domains) >= MAX_ALLOWLIST_ENTRIES:
                break
    return frozenset(domains)


def _is_allowlisted(host: str, path: Path) -> bool:
    if not path.is_file():
        return False
    domains = _load_allowlist(str(path), path.stat().st_mtime)
    return any(host == domain or host.endswith(f".{domain}") for domain in domains)


def _match_feed(parsed: ParsedURL, path: Path) -> bool:
    entries = _feed_entries(path)
    full_url = parsed.original.lower().rstrip("/")
    if full_url in entries:
        return True
    return any(
        entry == parsed.host or parsed.host.endswith(f".{entry}")
        for entry in entries
        if "://" not in entry and "/" not in entry
    )


def _google_lookup(url: str, api_key: str, timeout: float) -> dict[str, Any]:
    payload = {
        "client": {"clientId": "phishing-url-detector", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    response = _request_with_retry(
        "POST",
        GOOGLE_ENDPOINT,
        limiter=_LIMITERS["google"],
        timeout=timeout,
        params={"key": api_key},
        json=payload,
    )
    body = response.json()
    matches = body.get("matches", [])
    return {
        "status": "match" if matches else "clean",
        "threat_types": sorted({item.get("threatType", "unknown") for item in matches}),
    }


def _virustotal_lookup(url: str, api_key: str, timeout: float) -> dict[str, Any]:
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    response = _request_with_retry(
        "GET",
        f"{VIRUSTOTAL_ENDPOINT}/{url_id}",
        limiter=_LIMITERS["virustotal"],
        timeout=timeout,
        headers={"x-apikey": api_key},
    )
    body = response.json()
    stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    return {
        "status": "match" if malicious or suspicious else "clean",
        "malicious": malicious,
        "suspicious": suspicious,
    }


def check_intelligence(
    parsed: ParsedURL,
    enabled: bool = True,
    *,
    settings: Settings | None = None,
) -> LayerResult:
    if not enabled:
        return LayerResult(status="skipped", reasons=["Threat intelligence is disabled."])

    settings = settings or get_settings()
    reasons: list[str] = []
    sources: dict[str, Any] = {}
    score = 0
    confirmed = False

    if settings.blocklist_path.is_file():
        if _match_feed(parsed, settings.blocklist_path):
            score = max(score, 95)
            confirmed = True
            reasons.append("URL or hostname matched the configured offline blocklist.")
            sources["offline_blocklist"] = {"status": "match"}
        else:
            sources["offline_blocklist"] = {"status": "no_match"}
    else:
        sources["offline_blocklist"] = {"status": "unavailable"}
        reasons.append("Offline blocklist file is not present.")

    if settings.google_safe_browsing_key:
        try:
            result = _google_lookup(
                parsed.original,
                settings.google_safe_browsing_key,
                settings.request_timeout_seconds,
            )
            sources["google_safe_browsing"] = result
            if result["status"] == "match":
                score = max(score, 95)
                confirmed = True
                reasons.append("Google Safe Browsing reported a threat match.")
        except Exception as error:
            logger.warning("Google Safe Browsing lookup skipped (%s).", type(error).__name__)
            sources["google_safe_browsing"] = {"status": "error"}
            reasons.append("Google Safe Browsing lookup failed; continuing without it.")
    else:
        sources["google_safe_browsing"] = {"status": "skipped", "reason": "API key missing"}

    if settings.virustotal_api_key:
        try:
            result = _virustotal_lookup(
                parsed.original,
                settings.virustotal_api_key,
                settings.request_timeout_seconds,
            )
            sources["virustotal"] = result
            if result["status"] == "match":
                score = max(score, min(95, 50 + 10 * result["malicious"] + 5 * result["suspicious"]))
                confirmed = result["malicious"] > 0
                reasons.append(
                    "VirusTotal reported "
                    f"{result['malicious']} malicious and {result['suspicious']} suspicious detections."
                )
        except Exception as error:
            logger.warning("VirusTotal lookup skipped (%s).", type(error).__name__)
            sources["virustotal"] = {"status": "error"}
            reasons.append("VirusTotal lookup failed; continuing without it.")
    else:
        sources["virustotal"] = {"status": "skipped", "reason": "API key missing"}

    allowlisted = _is_allowlisted(parsed.host, settings.allowlist_path)
    sources["allowlist"] = {"status": "match" if allowlisted else "no_match"}
    if allowlisted:
        reasons.append("Hostname is present in the configured Tranco allowlist.")

    active_sources = any(
        value.get("status") in {"match", "clean", "no_match"}
        for key, value in sources.items()
        if key != "allowlist"
    )
    return LayerResult(
        status="ok" if active_sources or allowlisted else "skipped",
        risk_score=score,
        reasons=reasons,
        data={
            "sources": sources,
            "confirmed_malicious": confirmed,
            "allowlisted": allowlisted,
        },
    )
