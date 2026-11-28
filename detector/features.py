"""URL parsing, numeric features, and safe analyst defanging."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import SplitResult, urlsplit, urlunsplit


FEATURE_NAMES = (
    "url_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "subdomain_count",
    "has_at",
    "has_ip",
    "uses_https",
    "keyword_count",
    "has_shortener",
    "has_punycode",
    "has_suspicious_tld",
)

COMMON_TWO_PART_SUFFIXES = {"co.uk", "com.au", "co.in", "com.br", "co.nz"}


def _redact_component(value: str) -> str:
    return "[REDACTED]" if value else ""


@dataclass(frozen=True)
class ParsedURL:
    original: str
    parts: SplitResult
    host: str
    features: dict[str, int]

    @property
    def path(self) -> str:
        return self.parts.path

    @property
    def is_ip(self) -> bool:
        return bool(self.features["has_ip"])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """Return a practical registrable-domain approximation without network access."""
    host = host.strip(".").lower()
    labels = host.split(".")
    if len(labels) < 2 or _is_ip(host):
        return host
    suffix = ".".join(labels[-2:])
    if suffix in COMMON_TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


def parse_url(url: str) -> ParsedURL:
    candidate = url.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")
    if len(candidate) > 4096:
        raise ValueError("URL exceeds the 4096-character input limit.")

    normalized = candidate if "://" in candidate else f"https://{candidate}"
    parts = urlsplit(normalized)
    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    try:
        host = (parts.hostname or "").rstrip(".").lower()
        parts.port
    except ValueError as error:
        raise ValueError(f"Invalid URL authority: {error}") from error
    if not host:
        raise ValueError("URL must contain a hostname.")
    if any(character.isspace() for character in host):
        raise ValueError("Hostname cannot contain whitespace.")

    labels = host.split(".") if not _is_ip(host) else []
    domain_tokens = set(re.findall(r"[a-z0-9]+", host))
    path_tokens = set(re.findall(r"[a-z0-9]+", parts.path.lower()))
    keyword_count = sum(
        word in domain_tokens or word in path_tokens
        for word in (
            "login",
            "verify",
            "secure",
            "update",
            "bank",
            "account",
            "password",
            "confirm",
            "paypal",
            "amazon",
        )
    )
    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "shorturl.at",
        "cutt.ly",
        "rb.gy",
        "s.id",
        "soo.gd",
    }
    tld = labels[-1] if labels else ""
    features = {
        "url_length": len(candidate),
        "dot_count": candidate.count("."),
        "hyphen_count": candidate.count("-"),
        "digit_count": sum(character.isdigit() for character in candidate),
        "subdomain_count": max(0, len(labels) - 2),
        "has_at": int("@" in parts.netloc),
        "has_ip": int(_is_ip(host)),
        "uses_https": int(parts.scheme.lower() == "https"),
        "keyword_count": keyword_count,
        "has_shortener": int(
            any(host == item or host.endswith(f".{item}") for item in shorteners)
        ),
        "has_punycode": int(any(label.startswith("xn--") for label in labels)),
        "has_suspicious_tld": int(
            tld in {"click", "country", "ga", "gq", "icu", "ml", "stream", "tk", "top", "work", "xyz", "zip"}
        ),
    }
    return ParsedURL(candidate, parts, host, features)


def extract_url_features(url: str) -> dict[str, int]:
    return parse_url(url).features


def defang_url(url: str) -> str:
    """Return a non-clickable URL representation for analyst-facing output."""
    normalized = (
        url.strip()
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
        .replace("[@]", "@")
    )
    parsed = parse_url(normalized)
    scheme = "hxxps" if parsed.parts.scheme.lower() == "https" else "hxxp"
    safe = urlunsplit(
        (
            scheme,
            parsed.parts.netloc.rsplit("@", 1)[-1],
            parsed.parts.path,
            _redact_component(parsed.parts.query),
            _redact_component(parsed.parts.fragment),
        )
    )
    return defang_text(safe)


def defang_text(value: str) -> str:
    """Defang URL-like text, including unsupported schemes in error reports."""
    def replace_scheme(match: re.Match[str]) -> str:
        scheme = match.group(1).lower()
        if scheme in {"http", "hxxp"}:
            return "hxxp://"
        if scheme in {"https", "hxxps"}:
            return "hxxps://"
        return f"{scheme}[:]//"

    safe = re.sub(
        r"(?i)\b([a-z][a-z0-9+.-]*):\/\/",
        replace_scheme,
        value,
    )
    return safe.replace(".", "[.]").replace("@", "[@]")
