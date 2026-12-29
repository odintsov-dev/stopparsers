from datetime import UTC, datetime

# 2026-12-16 08:00:00 UTC == 11:00 MSK
BASE_TS = int(datetime(2026, 12, 16, 8, 0, tzinfo=UTC).timestamp())
UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
)


def write_process(proc, pid, name, user, system, started=1):
    directory = proc / str(pid)
    directory.mkdir(exist_ok=True)
    (directory / "stat").write_text(
        f"{pid} ({name}) S 1 1 1 0 0 0 0 0 0 0 {user} {system} 0 0 20 0 1 0 {started} 0\n"
    )


def combined_line(
    ip: str,
    ts: int,
    target: str,
    *,
    status: int = 200,
    method: str = "GET",
    ua: str = UA_CHROME,
    referer: str = "-",
    size: int = 5123,
) -> str:
    stamp = datetime.fromtimestamp(ts, UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size} "{referer}" "{ua}"\n'
