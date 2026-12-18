"""Parse Apache/Nginx common, combined and JSON access log lines."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

_LOG_RE = re.compile(
    r"^(?P<client>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?\s*$'
)
_ALLOWED_PROTOCOLS = {"HTTP/0.9", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3"}


@dataclass(frozen=True)
class AccessRecord:
    """One parsed web access log record."""

    source: str
    line: int
    client: str
    timestamp: str
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referer: str
    user_agent: str


@dataclass
class ParsedAccessLog:
    """Records and malformed lines from one or more files."""

    records: list[AccessRecord] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def parse_line(line: str, source: str, number: int) -> AccessRecord | None:
    """Parse one combined or common log line. Return None if malformed."""

    match = _LOG_RE.match(line.strip())
    if match is None:
        return None
    request = match.group("request").strip()
    parts = request.split()
    if len(parts) < 2:
        return None
    method = parts[0].upper()
    path = parts[1]
    protocol = parts[2].upper() if len(parts) >= 3 else ""
    if protocol and protocol not in _ALLOWED_PROTOCOLS:
        return None
    size_text = match.group("size")
    return AccessRecord(
        source=source,
        line=number,
        client=match.group("client"),
        timestamp=match.group("timestamp"),
        method=method,
        path=path,
        protocol=protocol,
        status=int(match.group("status")),
        size=0 if size_text == "-" else int(size_text),
        referer=match.group("referer") or "",
        user_agent=match.group("user_agent") or "",
    )


def _first(payload: dict[str, object], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            text = str(value).strip()
            if text:
                return text
    return ""


def parse_json_line(line: str, source: str, number: int) -> AccessRecord | None:
    """Parse one JSON access log object (nginx, Envoy, ALB, CloudFront style)."""

    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    client = _first(payload, ("client", "remote_addr", "client_ip", "src_ip", "remote_ip"))
    timestamp = _first(payload, ("timestamp", "time", "time_iso8601", "@timestamp", "date"))
    method = ""
    path = ""
    protocol = ""
    request = payload.get("request")
    if isinstance(request, str) and request.strip():
        parts = request.split()
        if len(parts) < 2:
            return None
        method = parts[0].upper()
        path = parts[1]
        protocol = parts[2].upper() if len(parts) >= 3 else ""
        if not protocol:
            protocol = _first(payload, ("protocol", "server_protocol", "http_protocol")).upper()
    else:
        method = _first(payload, ("method", "request_method", "http_method")).upper()
        path = _first(payload, ("path", "uri", "request_uri", "url"))
        protocol = _first(payload, ("protocol", "server_protocol", "http_protocol")).upper()
    if protocol and protocol not in _ALLOWED_PROTOCOLS:
        return None
    status_text = _first(payload, ("status", "status_code", "response_code", "http_status"))
    if not status_text:
        return None
    try:
        status = int(status_text)
    except ValueError:
        return None
    if not 100 <= status <= 599:
        return None
    size_text = _first(payload, ("size", "body_bytes_sent", "bytes", "bytes_sent"))
    try:
        size = int(size_text) if size_text and size_text != "-" else 0
    except ValueError:
        size = 0
    if not client or not method or not path:
        return None
    return AccessRecord(
        source=source,
        line=number,
        client=client,
        timestamp=timestamp,
        method=method,
        path=path,
        protocol=protocol,
        status=status,
        size=size,
        referer=_first(payload, ("referer", "http_referer", "referrer")),
        user_agent=_first(payload, ("user_agent", "http_user_agent", "userAgent")),
    )


def parse_text(text: str, source: str = "<stdin>") -> ParsedAccessLog:
    """Parse a whole access log file, auto-detecting combined and JSON lines."""

    parsed = ParsedAccessLog()
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            record = parse_json_line(stripped, source, number)
        else:
            record = parse_line(line, source, number)
        if record is None:
            parsed.malformed_lines.append((source, number, stripped[:200]))
        else:
            parsed.records.append(record)
    return parsed


def parse_combined_only(text: str, source: str = "<stdin>") -> ParsedAccessLog:
    """Parse a file as combined/common log lines only."""

    parsed = ParsedAccessLog()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        record = parse_line(line, source, number)
        if record is None:
            parsed.malformed_lines.append((source, number, line.strip()[:200]))
        else:
            parsed.records.append(record)
    return parsed


def merge(parsed: ParsedAccessLog, other: ParsedAccessLog) -> None:
    parsed.records.extend(other.records)
    parsed.malformed_lines.extend(other.malformed_lines)
