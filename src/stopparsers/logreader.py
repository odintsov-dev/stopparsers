"""Reads a time window from an access log and its rotated copies without loading whole files."""

import gzip
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from stopparsers.logformat import LogFormat, LogRecord

# access.log.1, access.log.2.gz, access.log-20261216, access.log-20261216.gz
_ROTATED_SUFFIX_RE = re.compile(r"^(?:\.\d+|-\d{8,10})?(?:\.gz)?$")
# nginx writes a line when a request finishes, so timestamps are only roughly ordered.
SEEK_SLACK_SECONDS = 120
_MIN_SEEK_SPAN = 64 * 1024
_PROBE_LINES = 50
_MISMATCH_MIN_LINES = 20

REASON_NO_FILES = "no_files"
REASON_NO_RECENT = "no_recent_entries"
REASON_STARTS_LATE = "log_starts_after_window"
REASON_BYTE_LIMIT = "byte_limit"
REASON_FORMAT = "format_mismatch"


@dataclass(slots=True)
class WindowReport:
    files: list[str] = field(default_factory=list)
    bytes_read: int = 0
    lines_total: int = 0
    lines_unparsed: int = 0
    lines_in_window: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.reasons


def find_log_files(path: Path) -> list[Path]:
    """The log and its rotated copies, oldest first."""
    directory, base = path.parent, path.name
    try:
        entries = list(directory.iterdir())
    except FileNotFoundError:
        return []
    found = []
    for entry in entries:
        name = entry.name
        if name.startswith(base) and _ROTATED_SUFFIX_RE.match(name[len(base) :]):
            try:
                if entry.is_file():
                    found.append((entry.stat().st_mtime, entry))
            except OSError:
                continue
    found.sort(key=lambda item: item[0])
    return [p for _, p in found]


class WindowReader:
    def __init__(self, path: Path | str, fmt: LogFormat, max_bytes: int) -> None:
        self.path = Path(path)
        self.fmt = fmt
        self.max_bytes = max_bytes

    def read(self, start: int, end: int, report: WindowReport) -> Iterator[LogRecord]:
        """Yield records with ``start <= ts < end``; fills ``report`` while iterating."""
        files = find_log_files(self.path)
        if not files:
            report.reasons.append(REASON_NO_FILES)
            return
        selected = [p for p in files if p.stat().st_mtime >= start]
        if not selected:
            report.reasons.append(REASON_NO_RECENT)
            return
        has_older = len(selected) < len(files)
        covered = has_older
        stopped = False
        for idx, path in enumerate(selected):
            report.files.append(str(path))
            with _open(path) as fh:
                offset = 0
                if not path.name.endswith(".gz"):
                    size = os.fstat(fh.fileno()).st_size
                    offset = self._seek_offset(fh, size, start - SEEK_SLACK_SECONDS)
                    fh.seek(offset)
                    if offset:
                        covered = True
                        fh.readline()
                first = True
                for raw in fh:
                    report.bytes_read += len(raw)
                    if report.bytes_read > self.max_bytes:
                        report.reasons.append(REASON_BYTE_LIMIT)
                        stopped = True
                        break
                    if not raw.strip():
                        continue
                    report.lines_total += 1
                    rec = self.fmt.parse(raw.decode("utf-8", errors="replace"))
                    if rec is None:
                        report.lines_unparsed += 1
                        continue
                    if first and idx == 0 and rec.ts <= start:
                        covered = True
                    first = False
                    if rec.ts > end + SEEK_SLACK_SECONDS:
                        stopped = True
                        break
                    if start <= rec.ts < end:
                        report.lines_in_window += 1
                        yield rec
            if stopped:
                break
        if not covered and REASON_BYTE_LIMIT not in report.reasons:
            report.reasons.append(REASON_STARTS_LATE)
        parsed = report.lines_total - report.lines_unparsed
        if report.lines_total and (
            parsed == 0
            or (
                report.lines_total >= _MISMATCH_MIN_LINES
                and report.lines_unparsed * 2 > report.lines_total
            )
        ):
            report.reasons.append(REASON_FORMAT)

    def _seek_offset(self, fh: BinaryIO, size: int, target: int) -> int:
        lo, hi = 0, size
        while hi - lo > _MIN_SEEK_SPAN:
            mid = (lo + hi) // 2
            ts = self._probe(fh, mid)
            if ts is None or ts >= target:
                hi = mid
            else:
                lo = mid
        return lo

    def _probe(self, fh: BinaryIO, offset: int) -> int | None:
        fh.seek(offset)
        fh.readline()
        for _ in range(_PROBE_LINES):
            raw = fh.readline()
            if not raw:
                return None
            rec = self.fmt.parse(raw.decode("utf-8", errors="replace"))
            if rec is not None:
                return rec.ts
        return None


def _open(path: Path) -> BinaryIO:
    if path.name.endswith(".gz"):
        return gzip.open(path, "rb")  # type: ignore[return-value]
    return path.open("rb")
