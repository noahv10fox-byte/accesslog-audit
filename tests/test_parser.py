from accesslog_audit.parser import ParsedAccessLog, merge, parse_line, parse_text

COMBINED = (
    '203.0.113.5 - alice [16/Dec/2026:22:00:01 +0000] "GET /login HTTP/1.1" 200 512 '
    '"-" "Mozilla/5.0"'
)
COMMON = '203.0.113.6 - - [16/Dec/2026:22:00:02 +0000] "HEAD /health HTTP/1.1" 200 -'


def test_parse_combined_common_and_blank_lines() -> None:
    parsed = parse_text("\n".join([COMBINED, COMMON, ""]), source="access.log")
    assert len(parsed.records) == 2
    first, second = parsed.records
    assert first.client == "203.0.113.5"
    assert first.method == "GET"
    assert first.path == "/login"
    assert first.protocol == "HTTP/1.1"
    assert first.status == 200
    assert first.size == 512
    assert first.user_agent == "Mozilla/5.0"
    assert second.client == "203.0.113.6"
    assert second.size == 0
    assert second.referer == ""
    assert parsed.malformed_lines == []


def test_parse_http2_and_malformed_lines() -> None:
    line = (
        '203.0.113.7 - - [16/Dec/2026:22:00:03 +0000] "POST /api HTTP/2.0" '
        '201 10 "https://x" "curl/8"'
    )
    parsed = parse_text("\n".join([line, "garbage", '1.2.3.4 - - [x] "-" 200 1']), source="a")
    assert len(parsed.records) == 1
    record = parsed.records[0]
    assert record.protocol == "HTTP/2.0"
    assert record.referer == "https://x"
    assert [item[1] for item in parsed.malformed_lines] == [2, 3]


def test_parse_line_rejects_bad_protocol_request_and_merge() -> None:
    assert parse_line("", "x", 1) is None
    bad_protocol = '1.2.3.4 - - [x] "GET / HTTP/9.9" 200 1'
    assert parse_line(bad_protocol, "x", 2) is None
    assert parse_line('1.2.3.4 - - [x] "GET" 200 1', "x", 3) is None
    target = ParsedAccessLog()
    merge(target, parse_text(COMBINED + "\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert len(target.records) == 1
    assert target.malformed_lines[0][0] == "b"
