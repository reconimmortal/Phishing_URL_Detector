"""Environment-backed configuration with safe defaults."""

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    cache_path: Path
    cache_ttl_seconds: int
    google_safe_browsing_key: str | None
    virustotal_api_key: str | None
    enrichment_enabled: bool
    max_redirects: int
    request_timeout_seconds: float
    blocklist_path: Path
    allowlist_path: Path


def get_settings() -> Settings:
    max_redirects = int(os.getenv("MAX_REDIRECTS", "5"))
    request_timeout = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "4"))
    return Settings(
        cache_path=Path(os.getenv("CACHE_PATH", str(PROJECT_ROOT / "data" / "cache.sqlite3"))),
        cache_ttl_seconds=int(os.getenv("CACHE_TTL_SECONDS", "86400")),
        google_safe_browsing_key=os.getenv("GOOGLE_SAFE_BROWSING_API_KEY") or None,
        virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY") or None,
        enrichment_enabled=os.getenv("ENRICHMENT_ENABLED", "false").lower() == "true",
        max_redirects=max(0, min(10, max_redirects)),
        request_timeout_seconds=max(0.25, min(15.0, request_timeout)),
        blocklist_path=Path(
            os.getenv("BLOCKLIST_PATH", str(PROJECT_ROOT / "data" / "feeds" / "blocklist.txt"))
        ),
        allowlist_path=Path(
            os.getenv("ALLOWLIST_PATH", str(PROJECT_ROOT / "data" / "tranco_top_domains.csv"))
        ),
    )
