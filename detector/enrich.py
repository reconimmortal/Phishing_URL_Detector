"""Bounded enrichment; scanned page content is never read or executed."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import logging
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from detector.cache import SQLiteTTLCache
from detector.config import get_settings
from detector.features import ParsedURL, defang_url, registered_domain
from detector.types import LayerResult

logger = logging.getLogger(__name__)
SAFE_USER_AGENT = "PhishingURLDetector/1.0 (defensive URL triage)"
MAX_RESPONSE_BYTES = 1_000_000


class UnsafeTargetError(ValueError):
    pass


def _resolve_public_addresses(host: str) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        addresses = sorted(
            {
                str(item[4][0])
                for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            }
        )
    if not addresses:
        raise OSError("DNS returned no addresses.")
    if any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise UnsafeTargetError("Target resolves to a non-public IP address.")
    return addresses


def _target_parts(url: str) -> tuple[str, int, str, str]:
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise UnsafeTargetError("Only absolute HTTP(S) URLs can be enriched.")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("Credentials in network enrichment URLs are not allowed.")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    if port not in {80, 443}:
        raise UnsafeTargetError("Only standard HTTP/HTTPS ports are allowed.")
    target = parts.path or "/"
    if parts.query:
        target += f"?{parts.query}"
    return parts.hostname.lower(), port, target, parts.scheme.lower()


def _request_once(
    url: str,
    method: str,
    ip_address: str,
    timeout: float,
    *,
    read_body: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    host, port, target, scheme = _target_parts(url)
    raw_socket = socket.create_connection((ip_address, port), timeout=timeout)
    sock = raw_socket
    if scheme == "https":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = context.wrap_socket(raw_socket, server_hostname=host)

    connection = http.client.HTTPConnection(ip_address, port=port, timeout=timeout)
    connection.sock = sock
    default_port = 443 if scheme == "https" else 80
    host_header = host if port == default_port else f"{host}:{port}"
    try:
        connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", host_header)
        connection.putheader("User-Agent", SAFE_USER_AGENT)
        connection.putheader("Accept", "application/json, */*;q=0.1")
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        body = response.read(MAX_RESPONSE_BYTES + 1) if read_body else b""
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("Enrichment response exceeded the size limit.")
        return response.status, headers, body
    finally:
        connection.close()


def _safe_request(
    url: str,
    method: str,
    timeout: float,
    max_redirects: int,
    *,
    read_body: bool = False,
) -> tuple[int, dict[str, str], bytes, str]:
    current = url
    for _ in range(max_redirects + 1):
        host, _, _, _ = _target_parts(current)
        addresses = _resolve_public_addresses(host)
        status, headers, body = _request_once(
            current, method, addresses[0], timeout, read_body=read_body
        )
        if status not in {301, 302, 303, 307, 308}:
            return status, headers, body, current
        location = headers.get("location")
        if not location:
            return status, headers, body, current
        current = urljoin(current, location)
        _target_parts(current)
    raise ValueError("Redirect limit exceeded.")


def _domain_age(domain: str, timeout: float, redirects: int) -> dict[str, Any]:
    url = f"https://rdap.org/domain/{domain}"
    status, _, body, final_url = _safe_request(
        url, "GET", timeout, redirects, read_body=True
    )
    if status != 200:
        return {"status": "unavailable", "http_status": status}
    import json

    payload = json.loads(body)
    dates = [
        item.get("eventDate")
        for item in payload.get("events", [])
        if item.get("eventAction", "").lower() in {"registration", "registered", "creation"}
    ]
    if not dates:
        return {"status": "unavailable", "rdap_url": final_url}
    created = datetime.fromisoformat(dates[0].replace("Z", "+00:00"))
    age_days = max(0, (datetime.now(timezone.utc) - created).days)
    return {
        "status": "ok",
        "created_at": created.isoformat(),
        "age_days": age_days,
        "new_domain": age_days < 30,
        "rdap_url": defang_url(final_url),
    }


def _certificate(host: str, address: str, timeout: float) -> dict[str, Any]:
    raw_socket = socket.create_connection((address, 443), timeout=timeout)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            der = tls_socket.getpeercert(binary_form=True)
    except OSError:
        raw_socket.close()
        raise
    if der is None:
        raise ValueError("TLS peer did not provide a certificate.")
    cert = x509.load_der_x509_certificate(der)
    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [
            str(name) for name in san_ext.value.get_values_for_type(x509.DNSName)
        ]
        ip_sans = [str(value) for value in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        ip_sans = []

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    candidates: list[str] = ip_sans if is_ip else sans
    if not candidates and not is_ip:
        candidates = [
            str(item.value)
            for item in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
    matches = any(
        host == pattern.lower()
        or (
            pattern.startswith("*.")
            and host.endswith(pattern[1:].lower())
            and host.count(".") == pattern.count(".")
        )
        for pattern in candidates
    )
    now = datetime.now(timezone.utc)
    before = cert.not_valid_before_utc
    after = cert.not_valid_after_utc
    return {
        "status": "ok",
        "issuer": cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        if cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        else cert.issuer.rfc4514_string(),
        "valid_from": before.isoformat(),
        "valid_until": after.isoformat(),
        "valid_now": before <= now <= after,
        "domain_mismatch": not matches,
        "subject_alt_names": [name.replace(".", "[.]") for name in sans],
    }


def _collect(parsed: ParsedURL, timeout: float, max_redirects: int) -> dict[str, Any]:
    addresses = _resolve_public_addresses(parsed.host)
    if parsed.is_ip:
        age = {"status": "skipped", "reason": "IP address has no registrable domain age."}
    else:
        try:
            age = _domain_age(registered_domain(parsed.host), timeout, max_redirects)
        except Exception as error:
            age = {"status": "error", "error": type(error).__name__}
    cert: dict[str, Any]
    if parsed.parts.scheme.lower() == "https":
        try:
            cert = _certificate(parsed.host, addresses[0], timeout)
        except Exception as error:
            cert = {"status": "error", "error": str(error)}
    else:
        cert = {"status": "skipped", "reason": "URL uses HTTP; no TLS certificate."}

    try:
        status, headers, _, final_url = _safe_request(
            parsed.original, "HEAD", timeout, max_redirects
        )
        if status in {405, 501}:
            status, headers, _, final_url = _safe_request(
                parsed.original, "GET", timeout, max_redirects
            )
        final_host = urlsplit(final_url).hostname
        redirect_data = {
            "status": status,
            "final_domain": final_host.replace(".", "[.]") if final_host else None,
            "redirected": final_url != parsed.original,
            "content_type": headers.get("content-type"),
        }
    except Exception as error:
        redirect_data = {"status": "error", "error": str(error)}

    reasons: list[str] = []
    risk = 0
    if age.get("new_domain"):
        risk += 35
        reasons.append(f"Domain was registered {age['age_days']} days ago (under 30 days).")
    if cert.get("domain_mismatch"):
        risk += 25
        reasons.append("TLS certificate does not match the hostname.")
    if cert.get("status") == "ok" and not cert.get("valid_now"):
        risk += 15
        reasons.append("TLS certificate is outside its validity period.")
    return {
        "status": "ok",
        "risk_score": min(100, risk),
        "reasons": reasons,
        "data": {
            "dns": {"status": "ok", "addresses": addresses},
            "domain_age": age,
            "tls": cert,
            "redirects": redirect_data,
        },
    }


def enrich_url(
    parsed: ParsedURL,
    enabled: bool = False,
    *,
    cache: SQLiteTTLCache | None = None,
    timeout: float | None = None,
    max_redirects: int | None = None,
) -> LayerResult:
    if not enabled:
        return LayerResult(status="skipped", reasons=["Network enrichment is disabled."])
    settings = get_settings()
    cache = cache or SQLiteTTLCache(settings.cache_path, settings.cache_ttl_seconds)
    cache_key = hashlib.sha256(parsed.original.encode("utf-8")).hexdigest()
    cached = cache.get("enrichment", cache_key)
    if cached is not None:
        return LayerResult(**cached)
    try:
        result = _collect(
            parsed,
            timeout if timeout is not None else settings.request_timeout_seconds,
            settings.max_redirects if max_redirects is None else max_redirects,
        )
        cache.put("enrichment", cache_key, result)
        return LayerResult(**result)
    except Exception as error:
        logger.warning("Skipping enrichment (%s).", type(error).__name__)
        return LayerResult(
            status="error",
            reasons=["Network enrichment failed; other detector layers continue."],
            data={"error": str(error)},
        )
