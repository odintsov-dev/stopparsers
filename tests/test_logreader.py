import gzip
import os
from pathlib import Path

from stopparsers.logformat import LogFormat
from stopparsers.logreader import (
    REASON_BYTE_LIMIT,
    REASON_FORMAT,
    REASON_NO_FILES,
    REASON_NO_RECENT,
    REASON_STARTS_LATE,
    WindowReader,
    WindowReport,
    find_log_files,
)

from .conftest import BASE_TS, combined_line

FMT = LogFormat("combined")


def write_log(path: Path, start: int, end: int, step: int = 1, gz: bool = False) -> None:
    data = "".join(
        combined_line(f"203.0.113.{ts % 200 + 1}", ts, f"/shop/?n={ts}")
        for ts in range(start, end, step)
    ).encode()
    if gz:
        with gzip.open(path, "wb") as fh:
            fh.write(data)
    else:
        path.write_bytes(data)
    os.utime(path, (end, end))


def read(path: Path, start: int, end: int, max_bytes: int = 10**9):
    report = WindowReport()
    records = list(WindowReader(path, FMT, max_bytes).read(start, end, report))
    return records, report


def test_window_in_large_file_uses_seek(tmp_path):
    log = tmp_path / "access.log"
    write_log(log, BASE_TS - 86400, BASE_TS + 3600)
    records, report = read(log, BASE_TS, BASE_TS + 900)
    assert len(records) == 900
    assert all(BASE_TS <= r.ts < BASE_TS + 900 for r in records)
    assert report.complete
    # 24h of log is ~10 MB; seeking must avoid reading most of it.
    assert report.bytes_read < log.stat().st_size // 10


def test_window_spans_rotated_and_gzipped_files(tmp_path):
    log = tmp_path / "access.log"
    write_log(tmp_path / "access.log.2.gz", BASE_TS - 7200, BASE_TS - 600, gz=True)
    write_log(tmp_path / "access.log.1", BASE_TS - 600, BASE_TS + 300)
    write_log(log, BASE_TS + 300, BASE_TS + 1200)
    (tmp_path / "access.log.bak").write_text("ignored")
    (tmp_path / "other.log").write_text("ignored")

    assert [p.name for p in find_log_files(log)] == [
        "access.log.2.gz",
        "access.log.1",
        "access.log",
    ]
    records, report = read(log, BASE_TS - 900, BASE_TS + 900)
    assert len(records) == 1800
    assert report.complete
    assert len(report.files) == 3


def test_old_rotated_files_are_skipped(tmp_path):
    log = tmp_path / "access.log"
    write_log(tmp_path / "access.log.1", BASE_TS - 7200, BASE_TS - 3600)
    write_log(log, BASE_TS - 3600, BASE_TS + 900)
    _, report = read(log, BASE_TS, BASE_TS + 900)
    assert report.files == [str(log)]
    assert report.complete


def test_log_starting_after_window_is_incomplete(tmp_path):
    log = tmp_path / "access.log"
    write_log(log, BASE_TS + 300, BASE_TS + 900)
    records, report = read(log, BASE_TS, BASE_TS + 900)
    assert len(records) == 600
    assert report.reasons == [REASON_STARTS_LATE]


def test_missing_and_stale_logs(tmp_path):
    _, report = read(tmp_path / "access.log", BASE_TS, BASE_TS + 900)
    assert report.reasons == [REASON_NO_FILES]
    log = tmp_path / "access.log"
    write_log(log, BASE_TS - 7200, BASE_TS - 3600)
    _, report = read(log, BASE_TS, BASE_TS + 900)
    assert report.reasons == [REASON_NO_RECENT]


def test_byte_limit_marks_report_incomplete(tmp_path):
    log = tmp_path / "access.log"
    write_log(log, BASE_TS, BASE_TS + 900)
    records, report = read(log, BASE_TS, BASE_TS + 900, max_bytes=20_000)
    assert 0 < len(records) < 900
    assert REASON_BYTE_LIMIT in report.reasons


def test_wrong_format_is_reported(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("".join(f"{BASE_TS + i} something else\n" for i in range(100)))
    os.utime(log, (BASE_TS + 900, BASE_TS + 900))
    records, report = read(log, BASE_TS, BASE_TS + 900)
    assert records == []
    assert REASON_FORMAT in report.reasons
