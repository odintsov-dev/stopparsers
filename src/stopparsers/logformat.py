"""Turns an nginx ``log_format`` string into a line parser."""

import re
from dataclasses import dataclass
from datetime import datetime

PRESETS = {
    "combined": (
        '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
        '"$http_referer" "$http_user_agent"'
    ),
    "main": (
        '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
        '"$http_referer" "$http_user_agent" "$http_x_forwarded_for"'
    ),
}
# Apache "combined" has the same textual layout.
PRESETS["apache_combined"] = PRESETS["combined"]

_KNOWN_PATTERNS = {
    "time_local": r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}",
    "time_iso8601": r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)",
    "status": r"\d{3}",
    "body_bytes_sent": r"\d+|-",
    "bytes_sent": r"\d+|-",
    "request_time": r"[\d.]+|-",
}
_VAR_RE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
_REQUEST_RE = re.compile(r"^([A-Z]{3,10}) (\S+)(?: (HTTP/[\d.]+))?$")


class LogFormatError(ValueError):
    """The log_format string cannot be used."""


@dataclass(frozen=True, slots=True)
class LogRecord:
    ip: str
    ts: int
    method: str
    target: str
    status: int
    referer: str
    user_agent: str


def parse_time_local(value: str) -> int:
    """``16/Dec/2026:10:50:12 +0300`` -> UTC epoch seconds."""
    day, mon, rest = value[0:2], value[3:6], value[7:]
    year, hh, mm, ss = rest[0:4], rest[5:7], rest[8:10], rest[11:13]
    sign, oh, om = rest[14], rest[15:17], rest[17:19]
    dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss))
    offset = (int(oh) * 3600 + int(om) * 60) * (1 if sign == "+" else -1)
    return _naive_to_epoch(dt) - offset


def parse_time_iso8601(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


_EPOCH = datetime(1970, 1, 1)


def _naive_to_epoch(dt: datetime) -> int:
    return int((dt - _EPOCH).total_seconds())


class LogFormat:
    """Compiled log format. ``parse`` returns ``None`` for lines that do not match."""

    def __init__(self, fmt: str) -> None:
        fmt = PRESETS.get(fmt, fmt)
        self.source = fmt
        parts: list[str] = []
        names: list[str] = []
        pos = 0
        matches = list(_VAR_RE.finditer(fmt))
        for i, m in enumerate(matches):
            parts.append(re.escape(fmt[pos : m.start()]))
            name = m.group(1) or m.group(2)
            end = matches[i + 1].start() if i + 1 < len(matches) else len(fmt)
            next_literal = fmt[m.end() : end]
            if name in names:
                parts.append(_pattern_for(name, next_literal))
            else:
                names.append(name)
                parts.append(f"(?P<{name}>{_pattern_for(name, next_literal)})")
            pos = m.end()
        parts.append(re.escape(fmt[pos:]))
        self.fields = tuple(names)
        self._check_required()
        # Extra trailing fields are tolerated so "combined" also reads "main"-style logs.
        self._regex = re.compile("^" + "".join(parts) + r"(?:\s.*)?$")
        self._time_field = "time_local" if "time_local" in names else "time_iso8601"

    def _check_required(self) -> None:
        names = set(self.fields)
        missing = []
        if "remote_addr" not in names:
            missing.append("$remote_addr")
        if not names & {"time_local", "time_iso8601"}:
            missing.append("$time_local or $time_iso8601")
        if "request" not in names and not {"request_method", "request_uri"} <= names:
            missing.append("$request (or $request_method and $request_uri)")
        if "status" not in names:
            missing.append("$status")
        if missing:
            raise LogFormatError("log format lacks required fields: " + ", ".join(missing))

    def parse(self, line: str) -> LogRecord | None:
        m = self._regex.match(line.rstrip("\r\n"))
        if not m:
            return None
        g = m.groupdict()
        try:
            if self._time_field == "time_local":
                ts = parse_time_local(g["time_local"])
            else:
                ts = parse_time_iso8601(g["time_iso8601"])
        except (ValueError, KeyError, IndexError):
            return None
        if "request" in g:
            rm = _REQUEST_RE.match(g["request"])
            if not rm:
                return None
            method, target = rm.group(1), rm.group(2)
        else:
            method, target = g["request_method"], g["request_uri"]
        return LogRecord(
            ip=g["remote_addr"],
            ts=ts,
            method=method,
            target=target,
            status=int(g["status"]),
            referer=_dash_to_empty(g.get("http_referer", "")),
            user_agent=_dash_to_empty(g.get("http_user_agent", "")),
        )


def _dash_to_empty(value: str) -> str:
    return "" if value == "-" else value


def _pattern_for(name: str, next_literal: str) -> str:
    if name in _KNOWN_PATTERNS:
        return f"(?:{_KNOWN_PATTERNS[name]})"
    if next_literal:
        return f"[^{re.escape(next_literal[0])}]*"
    return ".*?"
