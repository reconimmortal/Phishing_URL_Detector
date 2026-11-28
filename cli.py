"""Command-line scanner for individual URLs and URL files."""

import argparse
import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys

from detector.features import defang_text, defang_url, parse_url
from detector.logging_config import configure_logging
from detector.verdict import scan_url
from scan_history import format_local_timestamp, local_timezone_label

MAX_URLS_PER_FILE = 10_000
MAX_INPUT_FILE_BYTES = 5_000_000


def _safe_error_url(url: str) -> str:
    try:
        return defang_url(url)
    except ValueError:
        return defang_text(url)


def scan_one(url: str, *, enrich: bool = False) -> dict:
    return scan_url(url, enrich=enrich).to_dict()


def scan_many(urls: list[str], *, enrich: bool = False) -> list[dict]:
    if len(urls) > MAX_URLS_PER_FILE:
        raise ValueError(f"Input exceeds the {MAX_URLS_PER_FILE}-URL limit.")
    reports = []
    for url in urls:
        try:
            parse_url(url)
            reports.append(scan_one(url, enrich=enrich))
        except ValueError as error:
            safe_url = _safe_error_url(url)
            reports.append(
                {
                    "url": safe_url,
                    "defanged_url": safe_url,
                    "label": "ERROR",
                    "risk_score": 0,
                    "reasons": [str(error)],
                    "evidence": {},
                    "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }
            )
    return reports


def scan_file(path: Path, *, enrich: bool = False) -> list[dict]:
    if path.stat().st_size > MAX_INPUT_FILE_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_FILE_BYTES} bytes.")
    urls = []
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            value = line.strip()
            if value and not value.startswith("#"):
                urls.append(value)
                if len(urls) > MAX_URLS_PER_FILE:
                    raise ValueError(f"Input exceeds the {MAX_URLS_PER_FILE}-URL limit.")
    return scan_many(urls, enrich=enrich)


def render_reports(reports: list[dict], output_format: str) -> str:
    display_reports = []
    for report in reports:
        row = dict(report)
        checked_at = row.get("checked_at")
        if checked_at:
            row["checked_at"] = format_local_timestamp(checked_at)
            row["timestamp_utc"] = checked_at
        display_reports.append(row)
    if output_format == "json":
        return json.dumps(display_reports, indent=2, ensure_ascii=False)
    fields = (
        "url",
        "defanged_url",
        "label",
        "risk_score",
        "reasons",
        "checked_at",
        "timestamp_utc",
    )
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in display_reports:
        row = dict(row)
        row["reasons"] = json.dumps(row["reasons"], ensure_ascii=False)
        writer.writerow({field: row.get(field, "") for field in fields})
    return stream.getvalue()


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    parser = argparse.ArgumentParser(description="Defensive phishing URL triage.")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("scan", help="Scan one URL.")
    one.add_argument("url")
    one.add_argument("--format", choices=("json", "csv"), default="json")
    one.add_argument("--enrich", action="store_true")
    file_parser = commands.add_parser("file", help="Scan one URL per input-file line.")
    file_parser.add_argument("path", type=Path)
    file_parser.add_argument("--format", choices=("json", "csv"), default="json")
    file_parser.add_argument("--enrich", action="store_true")
    args = parser.parse_args(argv)

    try:
        reports = (
            [scan_one(args.url, enrich=args.enrich)]
            if args.command == "scan"
            else scan_file(args.path, enrich=args.enrich)
        )
    except (OSError, ValueError) as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 2
    print(render_reports(reports, args.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
