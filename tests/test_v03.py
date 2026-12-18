import json
from pathlib import Path
from typing import Any

from accesslog_audit.analyzer import Thresholds, analyze
from accesslog_audit.cli import main
from accesslog_audit.parser import (
    AccessRecord,
    looks_like_csv,
    parse_csv,
    parse_json_line,
    parse_line,
)

LINE = '203.0.113.9 - - [18/Dec/2026:00:00:00 +0000] "GET /login HTTP/1.1" 401 12 "-" "curl/8"'


def rec(
    path: str = "/login", status: int = 401, method: str = "POST", client: str = "c"
) -> AccessRecord:
    return AccessRecord(
        source="a.log",
        line=1,
        client=client,
        timestamp="t",
        method=method,
        path=path,
        protocol="HTTP/1.1",
        status=status,
        size=10,
        referer="",
        user_agent="Mozilla/5.0",
    )


def test_syslog_nested_json_and_csv_parsers() -> None:
    syslog = parse_line(
        "Dec 18 00:00:01 web nginx[42]: " + LINE,
        "syslog",
        1,
    )
    assert syslog is not None
    assert syslog.client == "203.0.113.9"
    iso = parse_line("2026-12-18T00:00:01Z web nginx: " + LINE, "syslog", 2)
    assert iso is not None and iso.method == "GET"
    nested = parse_json_line(
        json.dumps(
            {
                "timestamp": "2026-12-18T00:00:00Z",
                "httpRequest": {
                    "clientIp": "198.51.100.4",
                    "method": "POST",
                    "uri": "/admin",
                    "userAgent": "sqlmap",
                },
                "status": 403,
            }
        ),
        "cf.jsonl",
        3,
    )
    assert nested is not None
    assert nested.client == "198.51.100.4"
    assert nested.path == "/admin"
    csv_text = (
        "client,method,path,status,size,user_agent\n"
        "203.0.113.7,GET,/.env,200,10,curl/8\n"
        "not-a-row\n"
        "\n"
    )
    csv_parsed = parse_csv(csv_text, "export.csv")
    assert len(csv_parsed.records) == 1
    assert csv_parsed.records[0].path == "/.env"
    assert len(csv_parsed.malformed_lines) == 1
    assert parse_csv("", "empty.csv").records == []
    assert looks_like_csv(csv_text)
    assert not looks_like_csv('{"client":"c","status":200}')
    assert not looks_like_csv("plain line")
    assert not looks_like_csv("")


def test_login_bruteforce_request_flood_and_correlation() -> None:
    records = [rec("/wp-login.php", 401, "POST") for _ in range(5)]
    records.append(rec("/.env", 200, "GET"))
    result = analyze(
        records,
        Thresholds(max_login_failures=5, max_requests=6, max_auth_failures=99, max_404=99),
    )
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["login_bruteforce"]["severity"] == "medium"
    assert rules["request_flood"]["severity"] == "low"
    assert rules["recon_then_attack"]["severity"] == "high"
    assert result["thresholds"]["max_requests"] == 6
    assert result["thresholds"]["max_login_failures"] == 5
    get_login = analyze([rec("/login", 403, "GET")], Thresholds(max_login_failures=1))
    assert "login_bruteforce" not in {item["rule"] for item in get_login["findings"]}


def test_cli_csv_syslog_and_config(tmp_path: Path, capsys: Any) -> None:
    csv_file = tmp_path / "access.csv"
    csv_file.write_text(
        "client,method,path,status,size\n203.0.113.7,GET,/.env,200,10\n",
        encoding="utf-8",
    )
    assert main([str(csv_file), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["requests"] == 1
    assert payload["summary"]["malformed_lines"] == 0

    syslog_file = tmp_path / "syslog.log"
    syslog_file.write_text("Dec 18 00:00:01 web nginx[1]: " + LINE + "\n", encoding="utf-8")
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps({"ignore": ["login_bruteforce"], "fail_on": "medium", "min_severity": "medium"}),
        encoding="utf-8",
    )
    assert main([str(syslog_file), "--input-format", "syslog", "--config", str(config)]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    assert main([str(syslog_file), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main([str(csv_file), "--json", "--max-requests", "1", "--max-login-failures", "2"]) == 0
    capsys.readouterr()
