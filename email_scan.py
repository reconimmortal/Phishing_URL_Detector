"""Extract and triage links from .eml messages without opening them."""

import argparse
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
import re
import sys

from cli import render_reports, scan_many
from detector.logging_config import configure_logging

MAX_EMAIL_BYTES = 5_000_000
URL_PATTERN = re.compile(r"""(?i)\b(?:https?://|hxxps?://)[^\s<>"'`]+""")
TRAILING_PUNCTUATION = ".,;:!?)]}"


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.visible_text: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "a":
            self.hrefs.extend(value for key, value in attrs if key.lower() == "href" and value)

    def handle_data(self, data: str) -> None:
        self.visible_text.append(data)


def _normalize_defanged(url: str) -> str:
    return (
        url.replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
        .rstrip(TRAILING_PUNCTUATION)
    )


def _extract_from_text(text: str) -> list[str]:
    return [_normalize_defanged(match.group(0)) for match in URL_PATTERN.finditer(text)]


def extract_urls_from_eml(path: Path) -> list[str]:
    if path.stat().st_size > MAX_EMAIL_BYTES:
        raise ValueError(f"Email file exceeds the {MAX_EMAIL_BYTES}-byte limit.")
    raw_message = path.read_bytes()
    if len(raw_message) > MAX_EMAIL_BYTES:
        raise ValueError(f"Email file exceeds the {MAX_EMAIL_BYTES}-byte limit.")
    message = BytesParser(policy=policy.default).parsebytes(raw_message)
    found: list[str] = []
    for _, value in message.items():
        found.extend(_extract_from_text(str(value)))

    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            content = part.get_content()
            if not isinstance(content, str):
                raise ValueError("Email text part did not decode to text.")
            body = content
        except (LookupError, UnicodeDecodeError):
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                raise ValueError("Email text part could not be decoded.")
            body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        if content_type == "text/html":
            parser = LinkParser()
            parser.feed(body)
            for href in parser.hrefs:
                found.extend(_extract_from_text(href))
            found.extend(_extract_from_text(" ".join(parser.visible_text)))
        else:
            found.extend(_extract_from_text(body))

    unique: dict[str, None] = {}
    for url in found:
        if url.startswith(("http://", "https://")):
            unique.setdefault(url, None)
    return list(unique)


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    parser = argparse.ArgumentParser(description="Extract and scan links from an .eml file.")
    parser.add_argument("path", type=Path)
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--enrich", action="store_true")
    args = parser.parse_args(argv)
    try:
        urls = extract_urls_from_eml(args.path)
        reports = scan_many(urls, enrich=args.enrich)
    except (OSError, ValueError) as error:
        print(f"Email scan failed: {error}", file=sys.stderr)
        return 2
    output = render_reports(reports, args.format)
    if args.output:
        args.output.write_text(output + ("\n" if args.format == "json" else ""), encoding="utf-8")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
