from accesslog_audit.analyzer import Thresholds, analyze
from accesslog_audit.parser import AccessRecord


def rec(
    path: str,
    status: int = 200,
    method: str = "GET",
    ua: str = "Mozilla/5.0",
    client: str = "203.0.113.5",
    line: int = 1,
) -> AccessRecord:
    return AccessRecord(
        source="access.log",
        line=line,
        client=client,
        timestamp="16/Dec/2026:22:00:00 +0000",
        method=method,
        path=path,
        protocol="HTTP/1.1",
        status=status,
        size=100,
        referer="",
        user_agent=ua,
    )


def test_detects_traversal_sensitive_injection_scanner_and_method() -> None:
    records = [
        rec("/..%2fetc/passwd"),
        rec("/.env"),
        rec("/search?q=1%27%20OR%201%3D1"),
        rec("/index.php?x=%3Cscript%3Ealert(1)%3C/script%3E"),
        rec("/ping?host=1;whoami"),
        rec("/", ua="sqlmap/1.7.2#stable"),
        rec("/", method="TRACE"),
        rec("/<script>alert(1)</script>"),
    ]
    result = analyze(records)
    rules = [item["rule"] for item in result["findings"]]
    assert "path_traversal" in rules
    assert "sensitive_path" in rules
    assert "injection_attempt" in rules
    assert "scanner_user_agent" in rules
    assert "suspicious_method" in rules
    traversal = [item for item in result["findings"] if item["rule"] == "path_traversal"][0]
    assert traversal["severity"] == "high"
    assert traversal["count"] == 1
    assert result["summary"]["flagged_clients"] == 1
    assert result["summary"]["by_severity"]["high"] == 3
    assert "recon_then_attack" in rules
    assert result["findings"][0]["severity"] == "high"


def test_aggregates_duplicate_evidence_per_client() -> None:
    records = [
        rec("/.env"),
        rec("/.env"),
        rec("/.git/config"),
        rec("/.aws/credentials"),
        rec("/.ssh/id_rsa"),
    ]
    result = analyze(records)
    sensitive = [item for item in result["findings"] if item["rule"] == "sensitive_path"][0]
    assert sensitive["count"] == 4
    assert len(sensitive["examples"]) == 3


def test_client_burst_thresholds() -> None:
    records = [rec("/missing", status=404) for _ in range(3)]
    records += [rec("/login", status=401) for _ in range(2)]
    result = analyze(records, Thresholds(max_404=3, max_auth_failures=2))
    rules = {item["rule"] for item in result["findings"]}
    assert rules == {"high_error_client", "auth_failure_burst"}
    assert result["clients"][0]["not_found"] == 3
    assert result["clients"][0]["auth_failures"] == 2
    assert result["clients"][0]["flagged"] is True

    relaxed = analyze(records, Thresholds(max_404=10, max_auth_failures=10))
    assert relaxed["findings"] == []


def test_benign_traffic_has_no_findings() -> None:
    records = [
        rec("/", method="GET", ua="Mozilla/5.0"),
        rec("/api/items", method="POST", ua="curl/8.5.0"),
        rec("/static/app.js", method="HEAD", status=304),
        rec("/health", ua="kube-probe/1.29"),
    ]
    result = analyze(records)
    assert result["findings"] == []
    assert result["summary"]["flagged_clients"] == 0
    assert result["summary"]["requests"] == 4
    assert result["clients"][0]["status_4xx"] == 0
    assert result["clients"][0]["flagged"] is False
