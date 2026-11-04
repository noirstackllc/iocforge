"""Offline extraction of common indicators of compromise from untrusted text."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

# Defanged notation is common in public reports. Refang before matching.
URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>\"'`]+")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(r"(?i)(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])")
HASH_RE = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")
TRAILING = ".,;:!?)]}"


def _refang(text: str) -> str:
    text = re.sub(r"(?i)hxxps(?=://|\[:\]//)", "https", text)
    text = re.sub(r"(?i)hxxp(?=://|\[:\]//)", "http", text)
    text = re.sub(r"\[:\]", ":", text)
    text = re.sub(r"\[\.\]|\(\.\)", ".", text)
    return text


def _valid_domain(value: str) -> bool:
    return len(value) <= 253 and all(len(x) <= 63 for x in value.split("."))


def _normalize_url(value: str) -> str | None:
    value = value.rstrip(TRAILING)
    try:
        p = urlsplit(value)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return None
        host = p.hostname.lower()
        if not _valid_domain(host) and not _is_ip(host):
            return None
        # URLs with credentials are intentionally rejected to avoid exporting secrets.
        if p.username is not None or p.password is not None:
            return None
        port = p.port  # May raise ValueError for invalid port.
        netloc = host if port is None else f"{host}:{port}"
        return urlunsplit((p.scheme.lower(), netloc, p.path or "", p.query, ""))
    except ValueError:
        return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract(text: str, *, include_private: bool = False) -> list[dict[str, str]]:
    """Extract deduplicated indicators, without network requests or enrichment.

    Default excludes non-global IPs; URLs and domains are extracted regardless of
    DNS resolvability. This is heuristic extraction, not attribution or validation.
    """
    text = _refang(text)
    found: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: str) -> None:
        found[(kind, value)] = {"type": kind, "value": value}

    url_spans: list[tuple[int, int]] = []
    for match in URL_RE.finditer(text):
        value = _normalize_url(match.group())
        if value:
            add("url", value)
            url_spans.append(match.span())

    def outside_urls(start: int, end: int) -> bool:
        return not any(start < right and end > left for left, right in url_spans)

    for match in IP_RE.finditer(text):
        if not outside_urls(*match.span()):
            continue
        try:
            address = ipaddress.ip_address(match.group())
            if include_private or address.is_global:
                add("ipv4", str(address))
        except ValueError:
            continue

    for match in DOMAIN_RE.finditer(text):
        if not outside_urls(*match.span()):
            continue
        value = match.group().lower()
        if _valid_domain(value) and not _is_ip(value):
            add("domain", value)

    for match in HASH_RE.finditer(text):
        if outside_urls(*match.span()):
            value = match.group().lower()
            add({32: "md5", 40: "sha1", 64: "sha256"}[len(value)], value)

    return [found[key] for key in sorted(found)]


def export_json(indicators: list[dict[str, str]]) -> str:
    return json.dumps({"schema_version": "1.0", "count": len(indicators), "indicators": indicators}, indent=2) + "\n"


def export_csv(indicators: list[dict[str, str]]) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=["type", "value"], lineterminator="\n")
    writer.writeheader()
    for item in indicators:
        # Spreadsheet formula injection mitigation for CSV consumers.
        value = item["value"]
        if value.startswith(("=", "+", "-", "@", "\t", "\r")):
            value = "'" + value
        writer.writerow({"type": item["type"], "value": value})
    return output.getvalue()


_STIX_FIELDS = {"url": "url:value", "domain": "domain-name:value", "ipv4": "ipv4-addr:value", "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'"}


def export_stix(indicators: list[dict[str, str]]) -> str:
    """Create a basic STIX 2.1 Indicator bundle; no confidence/attribution asserted."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects = []
    for item in indicators:
        kind, value = item["type"], item["value"]
        if kind not in _STIX_FIELDS:
            continue
        safe_value = value.replace("\\", "\\\\").replace("'", "\\'")
        pattern = f"[{_STIX_FIELDS[kind]} = '{safe_value}']"
        stable_id = uuid.uuid5(uuid.NAMESPACE_URL, f"iocforge:{kind}:{value}")
        objects.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{stable_id}", "created": timestamp, "modified": timestamp, "name": f"IOCForge {kind} indicator", "pattern": pattern, "pattern_type": "stix", "valid_from": timestamp})
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return json.dumps(bundle, indent=2) + "\n"
