# Phishing URL Triage Tool

A defensive URL triage project for analyst education. It combines explainable
URL rules with optional machine learning, bounded network enrichment, offline
and vendor threat intelligence, and a defanged report. A verdict is not proof
that a site is safe or malicious.

Developed by Logeshwaran

## Features

- Explainable URL rules for host structure, keywords, IP addresses, shorteners,
  punycode, and suspicious TLDs.
- Optional metadata-validated Random Forest classification, with rule-based
  fallback when no usable model is available.
- Optional DNS, RDAP, TLS, and redirect enrichment with timeouts, destination
  checks, and a SQLite TTL cache.
- Optional Google Safe Browsing, VirusTotal, offline blocklist, and domain
  allowlist checks.
- Tkinter GUI, command-line scanner, FastAPI service, and `.eml` link scanner.
- Defanged output and redaction of URL user-info, query contents, and fragments.

## Architecture

```text
Tkinter GUI   CLI   EML scanner   FastAPI
      \        |       |          /
       +-------+-------+---------+
                  |
             verdict.py
       /          |           \
  features     rules       optional layers
                            ml / enrich / intel
                  |
       SQLite TTL cache + JSON evidence
```

Each layer returns a status, risk score, reasons, and structured evidence.
Unavailable services are recorded as skipped or error and do not stop the
other layers. The core rule engine requires no network and remains available
when no model or API keys are configured.

## Setup

Requires Python 3.10 or later.

```text
python -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` and set only the keys you intend to use. `.env`
is ignored by Git; do not commit keys:

```text
GOOGLE_SAFE_BROWSING_API_KEY=
VIRUSTOTAL_API_KEY=
ENRICHMENT_ENABLED=false
CACHE_PATH=data/cache.sqlite3
CACHE_TTL_SECONDS=86400
MAX_REDIRECTS=5
REQUEST_TIMEOUT_SECONDS=4
BLOCKLIST_PATH=data/feeds/blocklist.txt
ALLOWLIST_PATH=data/tranco_top_domains.csv
LOG_LEVEL=INFO
```

Threat-intelligence API keys are optional. Missing keys skip those lookups.
When enabled, the submitted URL is shared with the configured provider; do
not submit URLs containing credentials, private tokens, or other sensitive
query parameters.

## Project structure

```text
api/                 FastAPI endpoints
data/feeds/          Optional local threat-intelligence feeds
detector/            Parsing, rules, ML, enrichment, intelligence, verdict
tests/               Unit and mocked-network tests
app.py               Compatibility CLI entry point
cli.py               URL and file scanning CLI
email_scan.py        .eml URL extraction and scanning
gui.py               Tkinter interface
train_model.py       Model training
evaluate.py          Rule/ML evaluation
scan_history.py      CSV history and report export
make_screenshots.py  Capture verified results from the real GUI
requirements-dev.txt Optional screenshot dependency (Pillow)
screenshots/         Real GUI scan screenshots
```

## Usage

### Desktop GUI

```text
python gui.py
```

The GUI uses the shared verdict core, displays layer reasons and risk score,
and writes scans to a per-user application data `logs/history.csv` file.
Locked history files are retried three times before a timestamped fallback is
created, with the selected path shown in the GUI. New log entries and exported
reports use defanged URLs (`hxxp`/`hxxps`, `[.]`, and `[@]`). Legacy rows are
defanged when exported. URL user-info is removed and query/fragment contents
are replaced with `[REDACTED]` in analyst-facing output; detection still runs
on the original input. Optional reputation providers receive submitted URLs,
so do not enable them for URLs containing sensitive data.
History CSV logs store a local display column (`DD-MM-YYYY hh:mm AM/PM TZ`)
and a timezone-aware UTC ISO `timestamp_utc` column for sorting. Existing
history files are migrated when the next scan is logged. The GUI's "Checked
at" line uses local `DD-MM-YYYY hh:mm AM/PM` time; history, CLI, and exported
reports include a short timezone abbreviation.

### CLI

Scan a URL or one URL per line from a file:

```text
python cli.py scan "https://example.org/path" --format json
python cli.py file urls.txt --format csv
python cli.py scan "https://example.org/path" --enrich
```

`--enrich` enables passive DNS/RDAP/TLS/redirect checks for that run. File
scans are limited to 10,000 URLs and 5 MB. Results are JSON or CSV and defang
URLs before output.

### Email

```text
python email_scan.py message.eml --format json --output email-report.json
```

The parser extracts URLs from headers, plain text, HTML `href` attributes, and
visible HTML link text. It does not open links. EML files are limited to 5 MB.

### HTTP API

Run locally:

```text
uvicorn api.app:app --host 127.0.0.1 --port 8000
```

Endpoints:

- `GET /health`
- `POST /scan` with `{"url":"https://example.org"}`
- `POST /scan/batch` with `{"urls":["https://example.org","http://example.net"]}`

Request body limit is 1 MB, URLs are limited to 4096 characters, and batches
to 50 URLs. Responses use defanged URL values. The API has no built-in user
authentication; keep it on localhost or put it behind an authenticated,
access-controlled reverse proxy before exposing it to a network.

Example:

```text
curl.exe -X POST http://127.0.0.1:8000/scan -H "Content-Type: application/json" -d "{\"url\":\"https://example.org\"}"
```

### Docker

```text
docker build -t phishing-triage .
docker run --rm -p 127.0.0.1:8000:8000 phishing-triage
```

The image starts with network enrichment disabled, runs as a non-root user,
and does not include `.env`, datasets, feeds, or model artifacts. Mount data
and model directories if you need persistence or trained inference.

## Current status

Rule-based detection is active. The ML model, live network enrichment, and
offline blocklist are optional and disabled until configured.

## Screenshots

Regenerate these captures with `python make_screenshots.py` after installing
`requirements-dev.txt`.

Google homepage scan — SAFE:

![Google homepage scan](screenshots/safe-google.png)

GitHub login scan — SAFE:

![GitHub login scan](screenshots/safe-github-login.png)

IP-host phishing scan — PHISHING:

![IP-host phishing scan](screenshots/phishing-ip.png)

PayPal-themed phishing scan — PHISHING:

![PayPal-themed phishing scan](screenshots/phishing-paypal.png)

## Layer details and safety

### URL rules and verdict

`detector/features.py` parses HTTP(S) URLs, lowercases hostnames, computes
numeric features, and defangs output. `detector/rules.py` checks IP hosts,
user-information `@`, punycode, URL shorteners, suspicious TLDs, subdomain
depth, hostname structure, and keywords separately in domain and path.
`detector/verdict.py` combines available layer scores into `SAFE`,
`SUSPICIOUS`, or `PHISHING` with evidence for each layer. A Tranco allowlist
can reduce a weak score but cannot override strong rule evidence or a
confirmed intelligence match.

### Network enrichment

Enrichment is disabled by default. When enabled:

- DNS is resolved before requests; private, loopback, link-local, reserved,
  and other non-global destinations are rejected.
- Each HTTP redirect is resolved and checked again. Connections are pinned to
  a checked public IP to reduce DNS-rebinding risk.
- Redirect requests use `HEAD` first, a `GET` fallback only when required,
  strict timeouts, a small redirect cap, and a fixed User-Agent. Page response
  bodies are never read, parsed, rendered, or executed.
- RDAP response bodies are limited to 1 MB. TLS checks inspect certificate
  issuer, dates, and hostname match without loading page content.
- Results are cached in SQLite with a configurable TTL.

Some registries or sites may block these requests. A skipped or unavailable
enrichment source is not evidence that a URL is safe.

### Threat intelligence

`detector/intel.py` supports optional Google Safe Browsing and VirusTotal
lookups with timeouts, retries, and per-provider rate limits. It can also
match a local newline-separated feed in `data/feeds/blocklist.txt` and a
Tranco CSV/text domain list in `data/tranco_top_domains.csv`. Feed freshness
and provider availability affect results; a clean lookup is not a guarantee.

### Machine learning

Place a recent labelled dataset at `data/dataset.csv` with `url,label`
columns. The tool does not include or generate a dataset. Accepted label
examples include `phishing`/`legitimate`, `malicious`/`benign`, and `1`/`0`.

Training:

```text
python train_model.py
```

Training normalizes and deduplicates URLs, rejects conflicting duplicate
labels, audits single-feature perfect label proxies, and uses a stratified
five-fold holdout grouped by registered domain to reduce domain leakage. The
grouping uses a small built-in public-suffix approximation, not a complete
Public Suffix List. The saved model bundle includes its feature list, dataset
name/hash, training date, holdout metrics, and validation status. The loader
refuses missing or mismatched metadata and visibly falls back to rules.
Joblib model files use Python pickle serialization: load only model files you
trained or otherwise trust.

Evaluate the rule and ML layers on the same grouped holdout:

```text
python evaluate.py
```

Recall is highlighted because phishing misses matter; precision, F1,
false-positive rate, accuracy, and confusion matrix are also reported. Use
only metrics printed from your own real dataset run in project results.

Results: not yet evaluated on a real dataset.

## Tests

```text
python -m pytest
```

Network and provider calls are mocked in tests; the test suite does not query
external reputation services or open scanned URLs.

## Limitations and responsible use

- Rules and URL-only ML can miss new tactics and can flag legitimate URLs.
- URLs do not reveal page content, hosting reputation, or user interaction.
- Domain age and certificate data may be unavailable, stale, or misleading.
- A model's results depend on the dataset, label quality, time period, and
  domain diversity; holdout metrics are not a real-world guarantee.
- Optional reputation services receive submitted URLs. Review their privacy
  terms and your organization's data-handling rules first.
- This tool is for defensive education and authorized triage. Do not use it to
  probe services or networks without permission.

Structured logs are JSON and intentionally omit API keys and full submitted
URLs.
