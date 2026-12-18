"""Heuristic web access log triage."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from accesslog_audit.parser import AccessRecord

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SENSITIVE_PATHS = (
    "/.env",
    "/.git",
    "/.svn",
    "/.aws/",
    "/.ssh/",
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma/",
    "/adminer",
    "/server-status",
    "/actuator",
    "/vendor/phpunit",
    "/cgi-bin",
    "/manager/html",
    "/solr/admin",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/environ",
    "/shell.php",
    "/.htaccess",
    "/.git-credentials",
    "/.kube/config",
    "/.DS_Store",
    "/wp-config.php",
    "/config.php",
    "/backup.zip",
    "/db.sql",
    "/docker-compose.yml",
)
WEBSHELL_MARKERS = (
    "c99shell",
    "r57shell",
    "webshell",
    "?cmd=",
    "&cmd=",
    "cmd=whoami",
    "cmd=id",
    "base64_decode(",
)
SSRF_TOKENS = ("169.254.169.254", "metadata.google.internal")
LOGIN_PATH_RE = re.compile(r"(?:login|signin|sign-in|/auth|session|wp-login)", re.IGNORECASE)
RECON_RULES = {"sensitive_path", "scanner_user_agent"}
ATTACK_RULES = {
    "path_traversal",
    "injection_attempt",
    "log4j_jndi",
    "webshell_probe",
    "ssrf_attempt",
    "login_bruteforce",
}
SCANNER_TOKENS = (
    "sqlmap",
    "nikto",
    "nuclei",
    "gobuster",
    "dirbuster",
    "ffuf",
    "wpscan",
    "masscan",
    "zgrab",
    "acunetix",
    "nessus",
    "openvas",
    "whatweb",
    "wfuzz",
    "feroxbuster",
    "hydra",
)
INJECTION_PATTERNS = (
    re.compile(r"union\s+(?:all\s+)?select"),
    re.compile(r"'\s*or\s+'?\d+\s*=\s*\d+"),
    re.compile(r"\b(?:sleep|benchmark)\s*\(\s*\d+"),
    re.compile(r"information_schema"),
    re.compile(r"xp_cmdshell"),
    re.compile(r"<script"),
    re.compile(r"javascript:"),
    re.compile(r"onerror\s*="),
    re.compile(r"\$\([^)]*\)"),
    re.compile(r";\s*(?:id|whoami|cat|uname)\b"),
    re.compile(r"\|\s*(?:id|whoami|cat|uname)\b"),
)


def _decoded(path: str) -> str:
    return unquote(unquote(path)).lower()


def _is_traversal(raw_path: str, decoded: str) -> bool:
    raw_lower = raw_path.lower()
    return "../" in decoded or "..\\" in decoded or "%2e%2e" in raw_lower


def _is_ssrf(decoded: str) -> bool:
    if any(token in decoded for token in SSRF_TOKENS):
        return True
    if "?" not in decoded:
        return False
    query = decoded.split("?", 1)[1]
    return "http://" in query or "https://" in query


def _injection_match(decoded: str) -> str | None:
    for pattern in INJECTION_PATTERNS:
        if pattern.search(decoded):
            return pattern.pattern
    return None


def _add_example(store: dict[tuple[str, str], list[str]], key: tuple[str, str], value: str) -> None:
    examples = store[key]
    if value not in examples:
        examples.append(value)


def _event_finding(
    client: str,
    rule: str,
    severity: str,
    examples: list[str],
    message: str,
) -> dict[str, Any]:
    return {
        "client": client,
        "rule": rule,
        "severity": severity,
        "count": len(examples),
        "examples": examples[:3],
        "message": message,
    }


@dataclass(frozen=True)
class Thresholds:
    """Client burst thresholds."""

    max_404: int = 20
    max_auth_failures: int = 10
    max_5xx: int = 10
    max_requests: int = 100
    max_login_failures: int = 5


def analyze(records: list[AccessRecord], thresholds: Thresholds | None = None) -> dict[str, Any]:
    """Analyze parsed records and return a JSON-ready report."""

    config = thresholds or Thresholds()
    clients: Counter[str] = Counter()
    not_found: Counter[str] = Counter()
    auth_failures: Counter[str] = Counter()
    status_4xx: Counter[str] = Counter()
    status_5xx: Counter[str] = Counter()
    events: dict[tuple[str, str], list[str]] = defaultdict(list)
    findings: list[dict[str, Any]] = []
    client_rules: dict[str, set[str]] = defaultdict(set)
    login_failures: Counter[str] = Counter()

    for record in records:
        client = record.client
        clients[client] += 1
        if record.status == 404:
            not_found[client] += 1
        if record.status in {401, 403}:
            auth_failures[client] += 1
        if 400 <= record.status < 500:
            status_4xx[client] += 1
        if 500 <= record.status < 600:
            status_5xx[client] += 1

        raw_path = record.path.split("?", 1)[0]
        decoded = _decoded(record.path)
        if _is_traversal(raw_path, decoded):
            _add_example(events, (client, "path_traversal"), record.path)
        if any(marker in decoded for marker in SENSITIVE_PATHS):
            _add_example(events, (client, "sensitive_path"), record.path)
        if _injection_match(decoded) is not None:
            _add_example(events, (client, "injection_attempt"), record.path)
        if "${jndi:" in decoded or "jndi:ldap" in decoded or "jndi:rmi" in decoded:
            _add_example(events, (client, "log4j_jndi"), record.path)
        if _is_ssrf(decoded):
            _add_example(events, (client, "ssrf_attempt"), record.path)
        if any(marker in decoded for marker in WEBSHELL_MARKERS):
            _add_example(events, (client, "webshell_probe"), record.path)
        agent = record.user_agent.lower()
        if any(token in agent for token in SCANNER_TOKENS):
            _add_example(events, (client, "scanner_user_agent"), record.user_agent)
        if record.method in {"TRACE", "TRACK", "CONNECT"}:
            _add_example(events, (client, "suspicious_method"), f"{record.method} {record.path}")
        if (
            record.method == "POST"
            and record.status in {401, 403}
            and LOGIN_PATH_RE.search(decoded)
        ):
            login_failures[client] += 1

    rule_meta = {
        "path_traversal": ("high", "request paths contain directory traversal sequences"),
        "injection_attempt": (
            "high",
            "request paths contain SQL, script, or command injection markers",
        ),
        "sensitive_path": ("medium", "request paths target common sensitive files or admin panels"),
        "scanner_user_agent": ("medium", "user agent matches a known scanner or attack tool"),
        "suspicious_method": ("medium", "unusual HTTP method observed"),
        "log4j_jndi": ("high", "request contains a Log4j JNDI lookup payload"),
        "webshell_probe": ("high", "request matches a webshell or command parameter marker"),
        "ssrf_attempt": ("medium", "request references a cloud metadata endpoint or URL"),
    }
    for (client, rule), examples in events.items():
        severity, message = rule_meta[rule]
        client_rules[client].add(rule)
        findings.append(_event_finding(client, rule, severity, examples, message))
    for client, count in not_found.items():
        if count >= config.max_404:
            findings.append(
                {
                    "client": client,
                    "rule": "high_error_client",
                    "severity": "medium",
                    "count": count,
                    "examples": [],
                    "message": f"{count} 404 responses (threshold {config.max_404})",
                }
            )
    for client, count in auth_failures.items():
        if count >= config.max_auth_failures:
            findings.append(
                {
                    "client": client,
                    "rule": "auth_failure_burst",
                    "severity": "medium",
                    "count": count,
                    "examples": [],
                    "message": (
                        f"{count} 401/403 responses (threshold {config.max_auth_failures})"
                    ),
                }
            )
    for client, count in status_5xx.items():
        if count >= config.max_5xx:
            findings.append(
                {
                    "client": client,
                    "rule": "server_error_burst",
                    "severity": "low",
                    "count": count,
                    "examples": [],
                    "message": f"{count} 5xx responses (threshold {config.max_5xx})",
                }
            )
    for client, count in login_failures.items():
        if count >= config.max_login_failures:
            findings.append(
                {
                    "client": client,
                    "rule": "login_bruteforce",
                    "severity": "medium",
                    "count": count,
                    "examples": [],
                    "message": (
                        f"{count} failed login POST requests from one client "
                        f"(threshold {config.max_login_failures})"
                    ),
                }
            )
    for client, count in clients.items():
        if count >= config.max_requests:
            findings.append(
                {
                    "client": client,
                    "rule": "request_flood",
                    "severity": "low",
                    "count": count,
                    "examples": [],
                    "message": (
                        f"{count} requests from one client (threshold {config.max_requests})"
                    ),
                }
            )
    for item in findings:
        item_client = item.get("client")
        item_rule = item.get("rule")
        if isinstance(item_client, str) and isinstance(item_rule, str):
            client_rules[item_client].add(item_rule)
    for client, rules in sorted(client_rules.items()):
        if rules & RECON_RULES and rules & ATTACK_RULES:
            correlated_examples: list[str] = []
            for rule in sorted((rules & RECON_RULES) | (rules & ATTACK_RULES)):
                correlated_examples.extend(events[(client, rule)][:1])
            findings.append(
                _event_finding(
                    client,
                    "recon_then_attack",
                    "high",
                    correlated_examples or [client],
                    "client performed reconnaissance and exploit attempts in the same log",
                )
            )

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK[item["severity"]],
            item["client"],
            item["rule"],
        )
    )
    flagged_clients = sorted({item["client"] for item in findings})
    by_rule: dict[str, int] = {}
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    for item in findings:
        by_rule[item["rule"]] = by_rule.get(item["rule"], 0) + 1
        counts[item["severity"]] += 1
    client_summary = [
        {
            "client": client,
            "requests": count,
            "status_4xx": status_4xx[client],
            "status_5xx": status_5xx[client],
            "not_found": not_found[client],
            "auth_failures": auth_failures[client],
            "flagged": client in flagged_clients,
        }
        for client, count in sorted(clients.items(), key=lambda pair: (-pair[1], pair[0]))
    ]
    return {
        "summary": {
            "files_scanned": 0,
            "requests": len(records),
            "malformed_lines": 0,
            "clients": len(clients),
            "flagged_clients": len(flagged_clients),
            "findings": len(findings),
            "by_severity": counts,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "thresholds": {
            "max_404": config.max_404,
            "max_auth_failures": config.max_auth_failures,
            "max_5xx": config.max_5xx,
            "max_requests": config.max_requests,
            "max_login_failures": config.max_login_failures,
        },
        "findings": findings,
        "clients": client_summary,
    }
