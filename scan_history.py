"""CSV logging for URL scan results."""

from collections.abc import Iterable
import csv
import json
import os
from datetime import datetime
from pathlib import Path
import time
from typing import Any, Literal

from detector.features import defang_text, defang_url

WRITE_RETRIES = 3
RETRY_DELAY_SECONDS = 0.1


HistoryRow = dict[Literal["date", "url", "label", "score", "reasons"], Any]


def default_history_file() -> Path:
    """Return a per-user history path outside the project directory."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        base = Path(local_app_data)
    else:
        base = Path(
            os.environ.get(
                "XDG_STATE_HOME",
                str(Path.home() / ".local" / "state"),
            )
        )
    return base / "PhishingURLDetector" / "logs" / "history.csv"


def _append_row(history_file: Path, row: HistoryRow) -> None:
    write_header = not history_file.exists() or history_file.stat().st_size == 0
    with history_file.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=("date", "url", "label", "score", "reasons"),
        )
        if write_header:
            writer.writeheader()
        writer.writerow(row)


def log_scan(history_file: Path, url: str, result) -> Path:
    """Append a defanged scan, retry locks, and return the file that was used."""
    scanned_at = getattr(result, "checked_at", None) or datetime.now().astimezone().isoformat(
        timespec="seconds"
    )
    safe_url = getattr(result, "defanged_url", None) or defang_url(url)
    score = getattr(result, "risk_score", getattr(result, "score", 0))
    row: HistoryRow = {
        "date": scanned_at,
        "url": safe_url,
        "label": result.label,
        "score": score,
        "reasons": json.dumps(result.reasons, ensure_ascii=False),
    }

    history_file.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(WRITE_RETRIES + 1):
        try:
            _append_row(history_file, row)
            return history_file.resolve()
        except OSError:
            if attempt == WRITE_RETRIES:
                break
            time.sleep(RETRY_DELAY_SECONDS)

    timestamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    fallback_file = history_file.with_name(f"history_{timestamp}.csv")
    _append_row(fallback_file, row)
    return fallback_file.resolve()


def latest_history_file(history_file: Path) -> Path:
    """Return the most recently written primary or fallback history file."""
    candidates = [
        path
        for path in history_file.parent.glob(f"{history_file.stem}_*.csv")
        if path.is_file()
    ]
    if history_file.is_file():
        candidates.append(history_file)
    if not candidates:
        return history_file
    return max(candidates, key=lambda path: path.stat().st_mtime)


def history_files(history_file: Path) -> list[Path]:
    """Return all existing primary and timestamped history files in time order."""
    files = [
        path
        for path in history_file.parent.glob(f"{history_file.stem}_*.csv")
        if path.is_file()
    ]
    if history_file.is_file():
        files.append(history_file)
    return sorted(files, key=lambda path: path.stat().st_mtime)


def export_history(source: Path | Iterable[Path], destination: Path) -> None:
    """Export a CSV copy while defanging legacy rows as well as new rows."""
    sources = [source] if isinstance(source, Path) else list(source)
    fields = ["date", "url", "label", "score", "reasons"]
    rows = []
    for history_file in sources:
        with history_file.open(newline="", encoding="utf-8") as input_file:
            reader = csv.DictReader(input_file)
            if reader.fieldnames:
                fields = reader.fieldnames
            rows.extend(reader)
    with destination.open("w", newline="", encoding="utf-8") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            if "url" in row and row["url"]:
                try:
                    row["url"] = defang_url(row["url"])
                except ValueError:
                    row["url"] = defang_text(row["url"])
            writer.writerow(row)
