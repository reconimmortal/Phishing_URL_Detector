import pytest

from detector import defang_url, scan_url
from detector.types import LayerResult
from detector.verdict import _aggregate


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://192.168.45.20/bank/login.php", "PHISHING"),
        ("http://www.google.com@malicious-site.example.com/login", "PHISHING"),
        ("http://paypal-secure-login-verify.example.com/account/update", "PHISHING"),
        ("http://xn--pypal-4ve.example.com/verify", "PHISHING"),
        ("http://bit.ly/3xYzAbc", "PHISHING"),
        ("https://login.verify.account.update.secure-bank.example.org/confirm", "PHISHING"),
        ("https://www.google.com", "SAFE"),
        ("https://github.com/login", "SAFE"),
        ("https://www.wikipedia.org", "SAFE"),
    ],
)
def test_core_verdict_classifies_required_urls(url: str, expected: str) -> None:
    verdict = scan_url(url, use_ml=False, intelligence=False)

    assert verdict.label == expected
    assert 0 <= verdict.risk_score <= 100
    assert verdict.defanged_url.startswith(("hxxp://", "hxxps://"))
    assert {"rules", "ml", "enrichment", "intel"} == set(verdict.evidence)


def test_defanged_url_obfuscates_host_and_scheme() -> None:
    assert defang_url("https://www.example.com/a") == "hxxps://www[.]example[.]com/a"


def test_defanged_url_also_obfuscates_nested_query_url() -> None:
    value = defang_url("https://example.test/next?url=https://evil.test/path")

    assert "https://" not in value
    assert "evil[.]test" in value


def test_allowlist_only_reduces_weak_evidence() -> None:
    weak = {
        "rules": LayerResult(status="ok", risk_score=35),
        "ml": LayerResult(status="skipped"),
        "enrichment": LayerResult(status="skipped"),
        "intel": LayerResult(status="ok", data={"allowlisted": True}),
    }
    strong = {
        **weak,
        "rules": LayerResult(status="ok", risk_score=70),
    }

    assert _aggregate(weak) < 20
    assert _aggregate(strong) >= 70


def test_failed_optional_layer_does_not_abort_verdict(monkeypatch) -> None:
    def fail_intel(*_args, **_kwargs):
        raise OSError("provider unavailable")

    monkeypatch.setattr("detector.verdict.check_intelligence", fail_intel)

    verdict = scan_url("https://www.google.com", use_ml=False)

    assert verdict.label == "SAFE"
    assert verdict.evidence["intel"]["status"] == "error"
    assert any("Intel layer failed" in reason for reason in verdict.reasons)


def test_invalid_url_rejected() -> None:
    with pytest.raises(ValueError):
        scan_url("not a url", use_ml=False)
