import pytest

from detector.cache import SQLiteTTLCache
from detector.enrich import (
    UnsafeTargetError,
    _resolve_public_addresses,
    _safe_request,
    enrich_url,
)
from detector.features import parse_url


def test_private_dns_target_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        "detector.enrich.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("192.168.1.10", 0))
        ],
    )

    with pytest.raises(UnsafeTargetError):
        _resolve_public_addresses("internal.example")


def test_redirect_chain_resolves_and_caps_every_hop(monkeypatch) -> None:
    calls = []
    responses = iter(
        [
            (302, {"location": "https://second.example/final"}, b""),
            (200, {"content-type": "text/html"}, b""),
        ]
    )
    monkeypatch.setattr(
        "detector.enrich._resolve_public_addresses",
        lambda host: ["8.8.8.8"],
    )
    monkeypatch.setattr(
        "detector.enrich._request_once",
        lambda url, method, address, timeout, **kwargs: (
            calls.append((url, method, address, kwargs["read_body"])) or next(responses)
        ),
    )

    status, _, body, final_url = _safe_request(
        "https://first.example/start",
        "HEAD",
        timeout=1,
        max_redirects=2,
    )

    assert status == 200
    assert body == b""
    assert final_url == "https://second.example/final"
    assert calls == [
        ("https://first.example/start", "HEAD", "8.8.8.8", False),
        ("https://second.example/final", "HEAD", "8.8.8.8", False),
    ]


def test_redirect_to_private_address_is_rejected(monkeypatch) -> None:
    def fake_getaddrinfo(host, *_args, **_kwargs):
        address = "8.8.8.8" if host == "public.example" else "127.0.0.1"
        return [(2, 1, 6, "", (address, 0))]

    monkeypatch.setattr("detector.enrich.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        "detector.enrich._request_once",
        lambda *_args, **_kwargs: (
            302,
            {"location": "http://localhost/private"},
            b"",
        ),
    )

    with pytest.raises(UnsafeTargetError):
        _safe_request("http://public.example/", "HEAD", 1, 2)


def test_enrichment_failure_is_reported_without_raising(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        "detector.enrich._resolve_public_addresses",
        lambda _host: (_ for _ in ()).throw(OSError("DNS unavailable")),
    )
    cache = SQLiteTTLCache(tmp_path / "cache.sqlite3", ttl_seconds=60)

    result = enrich_url(
        parse_url("https://public.example"),
        enabled=True,
        cache=cache,
        timeout=1,
    )

    assert result.status == "error"
    assert "DNS unavailable" in result.data["error"]


def test_sqlite_cache_obeys_ttl(tmp_path) -> None:
    cache = SQLiteTTLCache(tmp_path / "cache.sqlite3", ttl_seconds=0)
    cache.put("test", "example", {"value": 1})

    assert cache.get("test", "example") is None


def test_sqlite_cache_returns_unexpired_value(tmp_path) -> None:
    cache = SQLiteTTLCache(tmp_path / "cache.sqlite3", ttl_seconds=60)
    cache.put("test", "example", {"value": 1})

    assert cache.get("test", "example") == {"value": 1}
