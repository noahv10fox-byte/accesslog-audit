import json
from pathlib import Path
from typing import Any

from accesslog_audit.analyzer import Thresholds, analyze
from accesslog_audit.cli import main
from accesslog_audit.parser import parse_json_line, parse_text

JSON_LINES = "\n".join(
    [
        json.dumps(
            {
                "remote_addr": "203.0.113.5",
                "time_iso8601": "2026-12-17T01:02:03Z",
                "request": "GET /search?q=${jndi:ldap://x/a} HTTP/1.1",
                "status": 403,
                "body_bytes_sent": 12,
                "http_user_agent": "sqlmap/1.7",
            }
        ),
        json.dumps(
            {
                "client": "203.0.113.5",
                "method": "POST",
                "uri": "/proxy?url=http://169.254.169.254/latest/meta-data/",
                "server_protocol": "HTTP/2.0",
                "status_code": "500",
                "size": "oops",
                "referer": "-",
                "user_agent": "curl/8",
            }
        ),
        json.dumps(
            {
                "client": "203.0.113.5",
                "request": "GET /cgi-bin/webshell?cmd=id HTTP/1.0",
                "status": 502,
                "bytes": "-",
            }
        ),
        json.dumps({"client": "203.0.113.9", "request": "GET / HTTP/1.1", "status": 200}),
        "{broken json",
        json.dumps({"client": "x", "request": "GET /", "status": "abc"}),
        json.dumps({"client": "x", "request": "GET /", "status": 99}),
        json.dumps({"client": "x", "request": "GET /", "status": 200, "protocol": "FTP"}),
        json.dumps({"client": "x", "request": "GET", "status": 200}),
        json.dumps(["not", "an", "object"]),
    ]
)


def test_json_log_parsing_and_malformed() -> None:
    parsed = parse_text(JSON_LINES, source="access.jsonl")
    assert len(parsed.records) == 4
    first = parsed.records[0]
    assert first.client == "203.0.113.5"
    assert first.method == "GET"
    assert first.protocol == "HTTP/1.1"
    assert first.status == 403
    assert first.size == 12
    assert first.timestamp == "2026-12-17T01:02:03Z"
    second = parsed.records[1]
    assert second.method == "POST"
    assert second.size == 0
    assert second.user_agent == "curl/8"
    assert second.referer == "-"
    assert parsed.records[2].size == 0
    assert [item[1] for item in parsed.malformed_lines] == [5, 6, 7, 8, 9, 10]
    assert (
        parse_json_line('{"client":"c","request":"GET /","status":200,"protocol":"FTP"}', "s", 1)
        is None
    )
    assert parse_json_line('{"client":"c","path":"/x","status":200,"method":"get"}', "s", 1)


def test_new_rules_and_5xx_threshold() -> None:
    records = parse_text(JSON_LINES).records
    result = analyze(records, Thresholds(max_5xx=2))
    found = {item["rule"]: item for item in result["findings"]}
    assert {"log4j_jndi", "webshell_probe", "ssrf_attempt", "server_error_burst"} <= set(found)
    assert found["log4j_jndi"]["severity"] == "high"
    assert found["webshell_probe"]["severity"] == "high"
    assert found["ssrf_attempt"]["severity"] == "medium"
    assert found["server_error_burst"]["severity"] == "low"
    assert result["thresholds"]["max_5xx"] == 2
    clean = analyze(
        parse_text('{"client":"c","request":"GET /ok?url=/local HTTP/1.1","status":200}').records
    )
    assert clean["findings"] == []
    assert analyze([])["findings"] == []


def test_cli_json_gate_and_baseline(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "access.jsonl"
    log.write_text(JSON_LINES, encoding="utf-8")
    assert main([str(log), "--json", "--max-5xx", "2"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["requests"] == 4
    assert payload["summary"]["malformed_lines"] == 6
    total = payload["summary"]["findings"]

    assert main([str(log), "--format", "sarif", "--max-5xx", "2"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total

    baseline = tmp_path / "baseline.json"
    assert main([str(log), "--write-baseline", str(baseline), "--max-5xx", "2"]) == 0
    capsys.readouterr()
    assert (
        main(
            [str(log), "--baseline", str(baseline), "--max-5xx", "2", "--fail-on", "any", "--json"]
        )
        == 0
    )
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(log), "--ignore", "ssrf_attempt,log4j_*", "--max-5xx", "2", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 2
    assert main([str(log), "--max-5xx", "2", "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(log), "--input-format", "json", "--min-severity", "high", "--json"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_combined_text_and_missing(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        '203.0.113.1 - - [17/Dec/2026:00:00:00 +0000] "GET /ok HTTP/1.1" 200 5 "-" "curl/8"\n',
        encoding="utf-8",
    )
    assert main([str(log)]) == 0
    text = capsys.readouterr().out
    assert "No suspicious access log patterns found." in text
    assert "Clients:" in text
    assert main([str(tmp_path / "missing.log"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err
    assert main([str(log), "--input-format", "json"]) == 0
    assert "malformed line(s)" in capsys.readouterr().out
