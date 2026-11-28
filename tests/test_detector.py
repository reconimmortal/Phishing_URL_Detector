import csv
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from detector import PHISHING_LABEL, SAFE_LABEL, analyze_url, detect_phishing
from scan_history import (
    export_history,
    format_local_timestamp,
    local_timezone_label,
    log_scan,
)


def test_legitimate_url_is_safe() -> None:
    result = analyze_url("https://www.wikipedia.org/about", use_ml=False)

    assert result.label == SAFE_LABEL
    assert detect_phishing("https://www.wikipedia.org/about") == SAFE_LABEL


def test_phishing_like_url_has_explanatory_reasons() -> None:
    result = analyze_url(
        "http://secure-update-account.example.com/verify",
        use_ml=False,
    )

    assert result.label == PHISHING_LABEL
    assert result.score >= 4
    assert any("keyword" in reason.lower() for reason in result.reasons)


def test_ip_host_is_parsed_and_flagged() -> None:
    result = analyze_url("http://192.0.2.10/login", use_ml=False)

    assert result.label == PHISHING_LABEL
    assert any("IP address" in reason for reason in result.reasons)


def test_shortener_is_reported_as_a_risk_indicator() -> None:
    result = analyze_url("https://bit.ly/abc123", use_ml=False)

    assert any("URL-shortening service" in reason for reason in result.reasons)


def test_punycode_and_suspicious_tld_are_reported() -> None:
    result = analyze_url("https://xn--bad-abc.xyz", use_ml=False)

    assert result.label == PHISHING_LABEL
    assert any("punycode" in reason for reason in result.reasons)
    assert any("TLD" in reason for reason in result.reasons)


def test_at_symbol_in_query_is_not_mistaken_for_host_user_info() -> None:
    result = analyze_url("https://example.com/search?q=user@example.com", use_ml=False)

    assert not any("'@'" in reason for reason in result.reasons)


def test_keywords_in_query_do_not_trigger_keyword_rules() -> None:
    result = analyze_url("https://example.com/search?q=bank+account", use_ml=False)

    assert not any("Suspicious keyword" in reason for reason in result.reasons)


def test_safe_and_phishing_scans_are_both_logged(tmp_path) -> None:
    history_file = tmp_path / "history.csv"
    scans = (
        ("https://www.wikipedia.org/about", SAFE_LABEL),
        ("http://192.0.2.10/login", PHISHING_LABEL),
    )

    for url, expected_label in scans:
        result = analyze_url(url, use_ml=False)
        assert result.label == expected_label
        log_scan(history_file, url, result)

    with history_file.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 2
    assert [row["label"] for row in rows] == [SAFE_LABEL, PHISHING_LABEL]
    assert all(row["date"] and row["url"] and row["score"] for row in rows)
    assert all(row["reasons"] for row in rows)
    assert rows[0]["url"] == "hxxps://www[.]wikipedia[.]org/about"


def test_history_stores_utc_and_exports_local_time(tmp_path) -> None:
    history_file = tmp_path / "history.csv"
    report_file = tmp_path / "report.csv"
    result = analyze_url("https://www.wikipedia.org/about", use_ml=False)

    log_scan(history_file, "https://www.wikipedia.org/about", result)

    with history_file.open(newline="", encoding="utf-8") as file:
        logged_row = next(csv.DictReader(file))
    logged_time = datetime.fromisoformat(logged_row["timestamp_utc"])
    assert logged_time.tzinfo is not None
    assert logged_time.utcoffset() == timedelta(0)
    assert logged_row["date"] == format_local_timestamp(logged_row["timestamp_utc"])

    export_history(history_file, report_file)

    with report_file.open(newline="", encoding="utf-8") as file:
        exported_row = next(csv.DictReader(file))
    assert exported_row["date"] == format_local_timestamp(logged_row["timestamp_utc"])
    assert exported_row["timestamp_utc"] == logged_row["timestamp_utc"]


def test_local_timestamp_formatter_converts_utc_for_display() -> None:
    timestamp = "2026-01-02T03:04:05+00:00"
    expected = (
        datetime.fromisoformat(timestamp).astimezone().strftime("%d-%m-%Y %I:%M %p")
        + f" {local_timezone_label(timestamp)}"
    )

    assert format_local_timestamp(timestamp) == expected


def test_history_uses_utc_timestamp_when_result_has_none(tmp_path) -> None:
    history_file = tmp_path / "history.csv"
    result = SimpleNamespace(
        checked_at=None,
        defanged_url="hxxps://example[.]com",
        label=SAFE_LABEL,
        score=0,
        reasons=[],
    )

    log_scan(history_file, "https://example.com", result)

    with history_file.open(newline="", encoding="utf-8") as file:
        logged_time = datetime.fromisoformat(
            next(csv.DictReader(file))["timestamp_utc"]
        )
    assert logged_time.tzinfo is not None
    assert logged_time.utcoffset() == timedelta(0)


def test_existing_history_is_migrated_before_appending(tmp_path) -> None:
    history_file = tmp_path / "history.csv"
    history_file.write_text(
        "date,url,label,score,reasons\n"
        "2026-01-02T03:04:05+00:00,hxxps://old[.]example,SAFE,0,[]\n",
        encoding="utf-8",
    )
    result = analyze_url("https://new.example", use_ml=False)

    log_scan(history_file, "https://new.example", result)

    with history_file.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        rows = list(reader)
        assert reader.fieldnames == [
            "date",
            "timestamp_utc",
            "url",
            "label",
            "score",
            "reasons",
        ]
    assert len(rows) == 2
    assert rows[0]["timestamp_utc"] == "2026-01-02T03:04:05+00:00"
    assert rows[0]["date"] == format_local_timestamp(rows[0]["timestamp_utc"])


def test_locked_history_falls_back_to_timestamped_file(tmp_path, monkeypatch) -> None:
    import scan_history
    from pathlib import Path

    history_file = tmp_path / "history.csv"
    result = analyze_url("https://www.wikipedia.org/about", use_ml=False)
    original_open = Path.open
    primary_attempts = []

    def open_with_locked_primary(path, *args, **kwargs):
        if path == history_file:
            primary_attempts.append(path)
            raise PermissionError("history file is locked")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_with_locked_primary)
    monkeypatch.setattr(scan_history.time, "sleep", lambda _delay: None)

    used_file = log_scan(history_file, "https://www.wikipedia.org/about", result)

    assert len(primary_attempts) == scan_history.WRITE_RETRIES + 1
    assert used_file.parent == tmp_path
    assert used_file.name.startswith("history_")
    assert used_file.suffix == ".csv"
    with used_file.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert len(rows) == 1
    assert rows[0]["label"] == SAFE_LABEL


def test_export_defangs_legacy_history_rows(tmp_path) -> None:
    source = tmp_path / "old-history.csv"
    destination = tmp_path / "report.csv"
    source.write_text(
        "date,url,label,score,reasons\n"
        "now,https://example.com,SAFE URL,0,[]\n",
        encoding="utf-8",
    )

    export_history(source, destination)

    output = destination.read_text(encoding="utf-8")
    assert "hxxps://example[.]com" in output
    assert "https://example.com" not in output


def test_scan_history_does_not_store_sensitive_url_values(tmp_path) -> None:
    url = "https://qa-user:qa-pass@example.com/login?token=QA-DUMMY-TOKEN"
    result = analyze_url(url, use_ml=False)
    history_file = tmp_path / "history.csv"

    log_scan(history_file, url, result)

    content = history_file.read_text(encoding="utf-8")
    assert "qa-user" not in content
    assert "qa-pass" not in content
    assert "QA-DUMMY-TOKEN" not in content
    assert "?[REDACTED]" in content


def test_export_includes_primary_and_fallback_history_files(tmp_path) -> None:
    primary = tmp_path / "history.csv"
    fallback = tmp_path / "history_20261128_132410.csv"
    destination = tmp_path / "report.csv"
    primary.write_text(
        "date,url,label,score,reasons\n"
        "2026-11-28T10:00:00+00:00,hxxps://safe[.]example,SAFE,0,[]\n",
        encoding="utf-8",
    )
    fallback.write_text(
        "date,url,label,score,reasons\n"
        "2026-11-28T10:01:00+00:00,hxxps://phish[.]example,PHISHING,80,[]\n",
        encoding="utf-8",
    )

    export_history((primary, fallback), destination)

    with destination.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    assert [row["label"] for row in rows] == ["SAFE", "PHISHING"]
    assert all(row["timestamp_utc"] for row in rows)


@pytest.mark.parametrize(
    ("url", "expected_label"),
    [
        ("http://192.168.45.20/bank/login.php", PHISHING_LABEL),
        ("http://www.google.com@malicious-site.example.com/login", PHISHING_LABEL),
        ("http://paypal-secure-login-verify.example.com/account/update", PHISHING_LABEL),
        ("http://xn--pypal-4ve.example.com/verify", PHISHING_LABEL),
        ("http://bit.ly/3xYzAbc", PHISHING_LABEL),
        (
            "https://login.verify.account.update.secure-bank.example.org/confirm",
            PHISHING_LABEL,
        ),
        ("https://www.google.com", SAFE_LABEL),
        ("https://github.com/login", SAFE_LABEL),
        ("https://www.wikipedia.org", SAFE_LABEL),
    ],
)
def test_reported_urls_have_expected_labels(
    url: str,
    expected_label: str,
    monkeypatch,
    tmp_path,
) -> None:
    import detector

    monkeypatch.setattr(detector, "MODEL_PATH", tmp_path / "missing.joblib")

    result = analyze_url(url)
    assert result.label == expected_label
    assert result.method == "rules"
    assert detect_phishing(url) == expected_label
