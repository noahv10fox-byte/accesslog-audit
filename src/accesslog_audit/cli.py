"""Command line interface for accesslog-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from accesslog_audit import __version__
from accesslog_audit.analyzer import SEVERITY_RANK, Thresholds, analyze
from accesslog_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from accesslog_audit.parser import (
    ParsedAccessLog,
    looks_like_csv,
    merge,
    parse_combined_only,
    parse_csv,
    parse_text,
)

PROG = "accesslog-audit"


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("value must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Triage web access logs for probes, traversal, injection, and bursts.",
    )
    parser.add_argument("files", nargs="+", help="Access log files to analyze.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "combined", "json", "csv", "syslog"),
        default="auto",
        help="Input format: combined/common, JSON lines, CSV, or syslog-prefixed (default: auto).",
    )
    parser.add_argument(
        "--max-404",
        type=_positive_int,
        default=20,
        help="404 responses per client that trigger high_error_client (default: 20).",
    )
    parser.add_argument(
        "--max-auth-failures",
        type=_positive_int,
        default=10,
        help="401/403 responses per client that trigger a burst finding (default: 10).",
    )
    parser.add_argument(
        "--max-5xx",
        type=_positive_int,
        default=10,
        help="5xx responses per client that trigger server_error_burst (default: 10).",
    )
    parser.add_argument(
        "--max-requests",
        type=_positive_int,
        default=100,
        help="Requests per client that trigger request_flood (default: 100).",
    )
    parser.add_argument(
        "--max-login-failures",
        type=_positive_int,
        default=5,
        help="Failed login POSTs per client that trigger login_bruteforce (default: 5).",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['requests']} request(s), "
        f"{summary['malformed_lines']} malformed line(s), {summary['clients']} client(s), "
        f"{summary['flagged_clients']} flagged."
    ]
    if not result["findings"]:
        lines.append("No suspicious access log patterns found.")
    else:
        lines.append(f"Findings ({len(result['findings'])}):")
        for item in result["findings"]:
            examples = ""
            if item.get("examples"):
                examples = f" examples={', '.join(item['examples'])}"
            lines.append(
                f"  [{item['severity'].upper()}] {item['client']} {item['rule']}: "
                f"{item['message']}{examples}"
            )
    if result["clients"]:
        lines.append("Clients:")
        for client in result["clients"]:
            lines.append(
                f"  {client['client']}: requests={client['requests']} "
                f"4xx={client['status_4xx']} 5xx={client['status_5xx']} "
                f"404={client['not_found']} auth_failures={client['auth_failures']} "
                f"flagged={'yes' if client['flagged'] else 'no'}"
            )
    return "\n".join(lines)


def _looks_like_jsonlines(text: str) -> bool:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line:
            return line.startswith("{")
    return False


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedAccessLog()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_json = args.input_format == "json" or (
            args.input_format == "auto" and _looks_like_jsonlines(text)
        )
        use_csv = args.input_format == "csv" or (
            args.input_format == "auto" and looks_like_csv(text)
        )
        if use_csv:
            merge(parsed, parse_csv(text, source=raw_path))
        elif use_json:
            merge(parsed, parse_text(text, source=raw_path))
        else:
            merge(parsed, parse_combined_only(text, source=raw_path))
    thresholds = Thresholds(
        max_404=args.max_404,
        max_auth_failures=args.max_auth_failures,
        max_5xx=args.max_5xx,
        max_requests=args.max_requests,
        max_login_failures=args.max_login_failures,
    )
    result = analyze(parsed.records, thresholds)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    threshold = SEVERITY_RANK[min_severity]
    result["findings"] = [
        item for item in result["findings"] if SEVERITY_RANK[item["severity"]] <= threshold
    ]
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
