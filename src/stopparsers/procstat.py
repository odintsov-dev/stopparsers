"""Best-effort per-process CPU accounting, relative to all host CPUs."""

from collections import Counter
from pathlib import Path

# Key by both PID and starttime. A recycled PID belongs to a different process.
type ProcessSnapshot = dict[tuple[int, int], tuple[str, int]]


def _group(name: str) -> str:
    if name.startswith("php-fpm"):
        return "php-fpm"
    if name in {"mysqld", "mariadbd"}:
        return "mysqld"
    if name == "nginx":
        return "nginx"
    if name.startswith("redis"):
        return "redis"
    if name in {"node", "nodejs"}:
        return "node"
    if name.startswith(("docker", "containerd")):
        return "docker"
    return "other"


def read_processes(proc: Path) -> ProcessSnapshot:
    result: ProcessSnapshot = {}
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            # comm can contain spaces and closing parentheses. The tail starts at field 3.
            pid, _, rest = raw.partition(" (")
            name, _, tail = rest.rpartition(")")
            if pid != entry.name or not tail:
                continue
            fields = tail.split()
            utime, stime, start = int(fields[11]), int(fields[12]), int(fields[19])
            if min(utime, stime, start) >= 0:
                result[int(pid), start] = (_group(name), utime + stime)
        except (OSError, ValueError, IndexError):
            # The process may have exited or may be hidden from the service user.
            continue
    return result


def group_usage(
    previous: ProcessSnapshot, current: ProcessSnapshot, total_ticks: int
) -> dict[str, float]:
    ticks: Counter[str] = Counter()
    for key, (group, value) in current.items():
        old = previous.get(key)
        if old is not None and value > old[1]:
            ticks[group] += value - old[1]
    return {group: round(100 * n / total_ticks, 2) for group, n in ticks.most_common()}
