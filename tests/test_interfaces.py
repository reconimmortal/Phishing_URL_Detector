from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

from fastapi.testclient import TestClient

import cli
from api.app import app
from email_scan import extract_urls_from_eml
from gui import format_checked_at, scan_for_gui


client = TestClient(app)


def test_gui_scan_function_uses_core_verdict() -> None:
    result = scan_for_gui("http://192.168.45.20/bank/login.php")

    assert result.label == "PHISHING"
    assert result.evidence["rules"]["status"] == "ok"


def test_gui_checked_at_uses_local_12_hour_time() -> None:
    timestamp = "2026-01-02T03:04:05+00:00"
    expected = datetime.fromisoformat(timestamp).astimezone().strftime(
        "%d-%m-%Y %I:%M %p"
    )

    displayed = format_checked_at(timestamp)

    assert displayed == expected


def test_api_health_and_scan_return_defanged_urls() -> None:
    assert client.get("/health").json() == {"status": "ok"}

    response = client.post("/scan", json={"url": "https://www.google.com"})

    assert response.status_code == 200
    body = response.json()
    assert body["label"] == "SAFE"
    assert body["url"] == "hxxps://www[.]google[.]com"
    assert body["defanged_url"] == body["url"]


def test_api_scan_redacts_userinfo_query_and_fragment() -> None:
    response = client.post(
        "/scan",
        json={
            "url": "https://qa-user:qa-pass@example.com/login"
            "?token=QA-DUMMY-TOKEN#access_token=QA-DUMMY-FRAGMENT"
        },
    )

    assert response.status_code == 200
    result_url = response.json()["url"]
    assert result_url == "hxxps://example[.]com/login?[REDACTED]#[REDACTED]"
    assert "qa-user" not in result_url
    assert "qa-pass" not in result_url
    assert "QA-DUMMY" not in result_url


def test_api_batch_validates_size_and_scans() -> None:
    response = client.post(
        "/scan/batch",
        json={"urls": ["https://www.google.com", "http://192.168.45.20/login"]},
    )

    assert response.status_code == 200
    assert [item["label"] for item in response.json()["results"]] == [
        "SAFE",
        "PHISHING",
    ]
    too_many = client.post("/scan/batch", json={"urls": ["https://a.test"] * 51})
    assert too_many.status_code == 422
    with_invalid = client.post(
        "/scan/batch",
        json={"urls": ["https://www.google.com", "ftp://invalid.example"]},
    )
    assert with_invalid.status_code == 200
    assert [row["label"] for row in with_invalid.json()["results"]] == ["SAFE", "ERROR"]
    assert "ftp://invalid.example" not in with_invalid.text


def test_api_validation_response_does_not_echo_input() -> None:
    secret_like_input = "x" * 5000

    response = client.post("/scan", json={"url": secret_like_input})

    assert response.status_code == 422
    assert secret_like_input not in response.text


def test_api_rejects_oversized_content_length() -> None:
    response = client.post(
        "/scan",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": "1000001",
        },
    )

    assert response.status_code == 413


def test_cli_json_and_csv_use_defanged_urls(monkeypatch) -> None:
    monkeypatch.setattr(
        cli,
        "scan_one",
        lambda url, enrich=False: {
            "url": "hxxps://example[.]com",
            "defanged_url": "hxxps://example[.]com",
            "label": "SAFE",
            "risk_score": 0,
            "reasons": [],
            "checked_at": "2026-01-02T03:04:05+00:00",
        },
    )

    reports = cli.scan_many(["https://example.com"])
    json_output = cli.render_reports(reports, "json")
    csv_output = cli.render_reports(reports, "csv")

    assert "hxxps://example[.]com" in json_output
    assert "hxxps://example[.]com" in csv_output
    assert "https://example.com" not in json_output
    assert "02-01-2026" in json_output
    assert "timestamp_utc" in json_output
    assert "timestamp_utc" in csv_output


def test_email_scanner_extracts_hidden_href_and_visible_url(tmp_path: Path) -> None:
    message = EmailMessage()
    message["Subject"] = "Review https://header.example.test"
    message.set_content("Text link: https://body.example.test/a")
    message.add_alternative(
        '<p><a href="https://target.example.test/login">https://visible.example.test</a></p>',
        subtype="html",
    )
    message_path = tmp_path / "message.eml"
    message_path.write_bytes(message.as_bytes())

    urls = extract_urls_from_eml(message_path)

    assert "https://header.example.test" in urls
    assert "https://body.example.test/a" in urls
    assert "https://target.example.test/login" in urls
    assert "https://visible.example.test" in urls


def test_email_scanner_normalizes_defanged_links(tmp_path: Path) -> None:
    message_path = tmp_path / "message.eml"
    message_path.write_text(
        "Subject: check hxxps://evil[.]example/login\n\n"
        "Click hxxp://bad[.]example/verify\n",
        encoding="utf-8",
    )

    assert extract_urls_from_eml(message_path) == [
        "https://evil.example/login",
        "http://bad.example/verify",
    ]
