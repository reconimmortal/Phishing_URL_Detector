import csv
from pathlib import Path
from types import SimpleNamespace

import pytest

from detector.config import Settings
from detector.features import parse_url
from detector.intel import (
    RateLimiter,
    _request_with_retry,
    check_intelligence,
)


def settings(tmp_path: Path, **overrides) -> Settings:
    values = {
        "cache_path": tmp_path / "cache.sqlite3",
        "cache_ttl_seconds": 60,
        "google_safe_browsing_key": None,
        "virustotal_api_key": None,
        "enrichment_enabled": False,
        "max_redirects": 2,
        "request_timeout_seconds": 1,
        "blocklist_path": tmp_path / "blocklist.txt",
        "allowlist_path": tmp_path / "allowlist.csv",
    }
    values.update(overrides)
    return Settings(**values)


def test_offline_feed_matches_hostname(tmp_path) -> None:
    feed = tmp_path / "blocklist.txt"
    feed.write_text("malicious.example\n", encoding="utf-8")

    result = check_intelligence(
        parse_url("https://sub.malicious.example/login"),
        settings=settings(tmp_path, blocklist_path=feed),
    )

    assert result.data["confirmed_malicious"] is True
    assert result.risk_score == 95
    assert any("offline blocklist" in reason.lower() for reason in result.reasons)


def test_allowlist_is_reported_without_marking_threat(tmp_path) -> None:
    allowlist = tmp_path / "tranco.csv"
    with allowlist.open("w", newline="", encoding="utf-8") as file:
        csv.writer(file).writerow(["1", "example.com"])

    result = check_intelligence(
        parse_url("https://www.example.com"),
        settings=settings(tmp_path, allowlist_path=allowlist),
    )

    assert result.data["allowlisted"] is True
    assert result.data["confirmed_malicious"] is False


def test_missing_keys_skip_vendor_requests(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        "detector.intel.requests.request",
        lambda *_args, **_kwargs: pytest.fail("No API key; must not make a request"),
    )

    result = check_intelligence(
        parse_url("https://example.com"),
        settings=settings(tmp_path),
    )

    assert result.status == "skipped"
    assert result.data["sources"]["google_safe_browsing"]["status"] == "skipped"
    assert result.data["sources"]["virustotal"]["status"] == "skipped"


def test_google_lookup_is_mocked_and_uses_configured_timeout(tmp_path, monkeypatch) -> None:
    calls = []

    class FakeResponse:
        status_code = 200
        headers = {}

        def raise_for_status(self):
            return None

        def json(self):
            return {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return FakeResponse()

    monkeypatch.setattr("detector.intel.requests.request", fake_request)
    monkeypatch.setattr("detector.intel._LIMITERS", {
        "google": RateLimiter(0),
        "virustotal": RateLimiter(0),
    })
    config = settings(tmp_path, google_safe_browsing_key="test-key")

    result = check_intelligence(
        parse_url("https://example.com/path"),
        settings=config,
    )

    assert calls[0][0:2] == ("POST", "https://safebrowsing.googleapis.com/v4/threatMatches:find")
    assert calls[0][2]["timeout"] == 1
    assert calls[0][2]["params"] == {"key": "test-key"}
    assert result.data["confirmed_malicious"] is True


def test_request_retries_server_error(monkeypatch) -> None:
    statuses = iter([503, 200])
    calls = []

    def fake_request(*_args, **_kwargs):
        calls.append(1)
        status = next(statuses)
        return SimpleNamespace(
            status_code=status,
            headers={},
            raise_for_status=lambda: None,
        )

    limiter = RateLimiter(0)
    monkeypatch.setattr("detector.intel.requests.request", fake_request)
    monkeypatch.setattr("detector.intel.time.sleep", lambda _delay: None)
    monkeypatch.setattr(limiter, "wait", lambda: None)

    response = _request_with_retry(
        "GET",
        "https://intel.example/api",
        limiter=limiter,
        timeout=1,
    )

    assert response.status_code == 200
    assert len(calls) == 2


def test_virustotal_lookup_uses_api_header_and_reports_detections(
    tmp_path,
    monkeypatch,
) -> None:
    calls = []

    class FakeResponse:
        status_code = 200
        headers = {}

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 2, "suspicious": 1}
                    }
                }
            }

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return FakeResponse()

    monkeypatch.setattr("detector.intel.requests.request", fake_request)
    monkeypatch.setattr(
        "detector.intel._LIMITERS",
        {"google": RateLimiter(0), "virustotal": RateLimiter(0)},
    )
    config = settings(tmp_path, virustotal_api_key="test-key")

    result = check_intelligence(
        parse_url("https://example.com"),
        settings=config,
    )

    assert calls[0][0] == "GET"
    assert calls[0][2]["headers"] == {"x-apikey": "test-key"}
    assert result.data["confirmed_malicious"] is True
    assert result.risk_score == 75


def test_rate_limiter_enforces_configured_interval() -> None:
    state = {"now": 100.0, "slept": []}

    def clock():
        return state["now"]

    def sleeper(delay):
        state["slept"].append(delay)
        state["now"] += delay

    limiter = RateLimiter(2.0, clock=clock, sleeper=sleeper)
    limiter.wait()
    limiter.wait()

    assert state["slept"] == [2.0]
