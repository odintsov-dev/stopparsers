import pytest

from stopparsers.logformat import LogFormat, LogFormatError, parse_time_local

from .conftest import BASE_TS, combined_line


def test_combined_line_is_parsed():
    rec = LogFormat("combined").parse(
        combined_line("203.0.113.5", BASE_TS, "/shop/?filter_color=red", status=200)
    )
    assert rec is not None
    assert rec.ip == "203.0.113.5"
    assert rec.ts == BASE_TS
    assert rec.method == "GET"
    assert rec.target == "/shop/?filter_color=red"
    assert rec.status == 200
    assert rec.referer == ""
    assert rec.user_agent.startswith("Mozilla/5.0")


def test_ipv6_and_timezone_offset():
    line = (
        '2001:db8::10 - - [16/Dec/2026:11:00:00 +0300] "GET /shop/ HTTP/2.0" 200 10 '
        '"https://example.com/" "curl/8.5"'
    )
    rec = LogFormat("combined").parse(line)
    assert rec is not None
    assert rec.ip == "2001:db8::10"
    assert rec.ts == BASE_TS
    assert rec.referer == "https://example.com/"


def test_time_local_is_locale_independent():
    assert parse_time_local("16/Dec/2026:08:00:00 +0000") == BASE_TS


def test_main_preset_and_trailing_fields_are_tolerated():
    line = combined_line("198.51.100.7", BASE_TS, "/").rstrip("\n") + ' "-" rt=0.123'
    assert LogFormat("main").parse(line) is not None
    assert LogFormat("combined").parse(line) is not None


def test_custom_iso8601_format():
    fmt = LogFormat('$remote_addr [$time_iso8601] "$request" $status "$http_user_agent"')
    rec = fmt.parse('192.0.2.1 [2026-12-16T11:00:00+03:00] "GET /a?b=1 HTTP/1.1" 404 "UA x"')
    assert rec is not None
    assert (rec.ts, rec.status, rec.target, rec.user_agent) == (BASE_TS, 404, "/a?b=1", "UA x")


def test_method_and_uri_instead_of_request():
    fmt = LogFormat("$remote_addr [$time_local] $request_method $request_uri $status")
    rec = fmt.parse("192.0.2.1 [16/Dec/2026:08:00:00 +0000] HEAD /x?y=1 301")
    assert rec is not None
    assert (rec.method, rec.target, rec.status) == ("HEAD", "/x?y=1", 301)


@pytest.mark.parametrize(
    "line",
    [
        "garbage",
        "",
        '203.0.113.5 - - [16/Dec/2026:08:00:00 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"',
    ],
)
def test_bad_lines_return_none(line):
    assert LogFormat("combined").parse(line) is None


def test_missing_required_fields():
    with pytest.raises(LogFormatError, match=r"\$status"):
        LogFormat('$remote_addr [$time_local] "$request"')
    with pytest.raises(LogFormatError, match=r"\$remote_addr"):
        LogFormat("[$time_local] $request $status")
