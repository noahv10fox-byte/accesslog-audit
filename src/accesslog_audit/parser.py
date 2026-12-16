"""Parse Apache/Nginx common and combined access log lines."""

from __future__ import annotations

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


def parse_text(text: str, source: str = "<stdin>") -> ParsedAccessLog:
    """Parse a whole access log file, keeping malformed lines."""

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
