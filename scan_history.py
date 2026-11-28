"""CSV logging for URL scan results."""

from collections.abc import Iterable
import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import time
from typing import Any, Literal

from detector.features import defang_text, defang_url

WRITE_RETRIES = 3
RETRY_DELAY_SECONDS = 0.1
HISTORY_FIELDS = ("date", "timestamp_utc", "url", "label", "score", "reasons")


HistoryRow = dict[
    Literal["date", "timestamp_utc", "url", "label", "score", "reasons"],
    Any,
]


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
    if not write_header:
        with history_file.open(newline="", encoding="utf-8") as file:
            existing_fields = next(csv.reader(file), [])
        if tuple(existing_fields) != HISTORY_FIELDS:
            temporary_file = tempfile.NamedTemporaryFile(
                dir=history_file.parent,
                prefix=f".{history_file.stem}_",
                suffix=".tmp",
                delete=False,
            )
            temporary_path = Path(temporary_file.name)
            temporary_file.close()
            try:
                export_history(history_file, temporary_path)
                os.replace(temporary_path, history_file)
            finally:
                if temporary_path.exists():
                    temporary_path.unlink()
    with history_file.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=HISTORY_FIELDS)
        if write_header:
            writer.writeheader()
        writer.writerow(row)


def _local_datetime(timestamp: str) -> datetime:
    parsed = datetime.fromisoformat(timestamp)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone()


def format_local_timestamp(timestamp: str, *, include_timezone: bool = True) -> str:
    """Format an ISO timestamp for display in the machine's local timezone."""
    try:
        local_time = _local_datetime(timestamp)
    except ValueError:
        return timestamp
    formatted = local_time.strftime("%d-%m-%Y %I:%M %p")
    if not include_timezone:
        return formatted
    return f"{formatted} {local_timezone_label(timestamp)}"


def local_timezone_label(timestamp: str | None = None) -> str:
    """Return a short timezone abbreviation for a local timestamp."""
    try:
        local_time = _local_datetime(timestamp) if timestamp else datetime.now().astimezone()
    except ValueError:
        local_time = datetime.now().astimezone()
    name = local_time.tzname() or "Local"
    if name.upper() in {"UTC", "GMT"} or (len(name) <= 5 and name.isalpha()):
        return name.upper()
    return "".join(part[0] for part in name.split()).upper()


def _utc_iso_timestamp(timestamp: str | None) -> str:
    if not timestamp:
        parsed = datetime.now(timezone.utc)
    else:
        parsed = datetime.fromisoformat(timestamp)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def log_scan(history_file: Path, url: str, result) -> Path:
    """Append a defanged scan, retry locks, and return the file that was used."""
    scanned_at = _utc_iso_timestamp(getattr(result, "checked_at", None))
    safe_url = getattr(result, "defanged_url", None) or defang_url(url)
    score = getattr(result, "risk_score", getattr(result, "score", 0))
    row: HistoryRow = {
        "date": format_local_timestamp(scanned_at),
        "timestamp_utc": scanned_at,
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
    """Export local display dates with their sortable UTC ISO timestamps."""
    sources = [source] if isinstance(source, Path) else list(source)
    fields = list(HISTORY_FIELDS)
    rows = []
    for history_file in sources:
        with history_file.open(newline="", encoding="utf-8") as input_file:
            reader = csv.DictReader(input_file)
            if reader.fieldnames:
                for field in reader.fieldnames:
                    if (
                        field not in {"date", "timestamp_utc", "timezone"}
                        and field not in fields
                    ):
                        fields.append(field)
            rows.extend(dict(row) for row in reader)
    with destination.open("w", newline="", encoding="utf-8") as output_file:
        writer = csv.DictWriter(output_file, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            row.pop("timezone", None)
            raw_timestamp = row.get("timestamp_utc") or row.get("date", "")
            try:
                timestamp_utc = _utc_iso_timestamp(raw_timestamp) if raw_timestamp else ""
            except ValueError:
                timestamp_utc = ""
            row["timestamp_utc"] = timestamp_utc
            row["date"] = (
                format_local_timestamp(timestamp_utc)
                if timestamp_utc
                else row.get("date", "")
            )
            if "url" in row and row["url"]:
                try:
                    row["url"] = defang_url(row["url"])
                except ValueError:
                    row["url"] = defang_text(row["url"])
            writer.writerow(row)
