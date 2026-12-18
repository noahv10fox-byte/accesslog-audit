import json
from pathlib import Path
from typing import Any

from accesslog_audit import __version__
from accesslog_audit.cli import main, render_text


def line(path: str, status: int = 200, method: str = "GET", ua: str = "Mozilla/5.0") -> str:
    return (
        f'203.0.113.5 - - [16/Dec/2026:22:00:01 +0000] "{method} {path} HTTP/1.1" '
        f'{status} 123 "-" "{ua}"'
    )


SAMPLE = "\n".join(
    [
        line("/"),
        line("/.env"),
        line("/..%2fetc/passwd"),
        line("/login?q=1%27%20OR%201%3D1"),
        line("/", ua="sqlmap/1.7"),
        line("/admin", method="TRACE"),
        line("/missing", status=404),
        "bad line",
    ]
)


def test_cli_json_and_burst_thresholds(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "access.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["requests"] == 7
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["summary"]["flagged_clients"] == 1
    assert payload["errors"] == []

    assert main([str(log), "--json", "--max-404", "1"]) == 0
    strict = json.loads(capsys.readouterr().out)
    assert any(item["rule"] == "high_error_client" for item in strict["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    log = tmp_path / "access.log"
    log.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(log)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 7 request(s), 1 malformed line(s), 1 client(s), 1 flagged." in text
    assert "Findings (" in text
    assert "[HIGH]" in text
    assert "path_traversal" in text
    assert "Clients:" in text
    assert "404=1" in text

    assert main([str(log), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.log"
    clean.write_text(line("/") + "\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No suspicious access log patterns found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.log"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.log")


def test_cli_version_and_invalid_threshold(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.2.0"
    assert "0.2.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--max-404", "0"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "value must be at least 1" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "requests": 0,
            "malformed_lines": 0,
            "clients": 0,
            "flagged_clients": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
        "clients": [],
    }
    assert "No suspicious access log patterns found." in render_text(result)
