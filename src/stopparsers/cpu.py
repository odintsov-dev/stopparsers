"""Host CPU deltas and consecutive high-load or recovery intervals."""

from dataclasses import dataclass
from pathlib import Path

from stopparsers.config import TriggerConfig

SAMPLE_SECONDS = 60
MAX_GAP_SECONDS = 90


@dataclass(frozen=True, slots=True)
class CpuSnapshot:
    ts: int
    monotonic: float
    boot_id: str
    ticks: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CpuSample:
    start: int
    end: int
    total_ticks: int
    busy: float
    iowait: float
    steal: float


def read_cpu(proc: Path, ts: int, monotonic: float) -> CpuSnapshot:
    with (proc / "stat").open(encoding="ascii") as fh:
        fields = fh.readline().split()
    # guest and guest_nice are already included in user and nice.
    if len(fields) < 9 or fields[0] != "cpu" or not all(v.isdecimal() for v in fields[1:9]):
        raise ValueError("invalid aggregate CPU counters")
    boot_id = (proc / "sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if not boot_id:
        raise ValueError("missing boot ID")
    return CpuSnapshot(ts, monotonic, boot_id, tuple(map(int, fields[1:9])))


def cpu_delta(previous: CpuSnapshot, current: CpuSnapshot) -> CpuSample | None:
    elapsed = current.monotonic - previous.monotonic
    if previous.boot_id != current.boot_id or not 0 < elapsed <= MAX_GAP_SECONDS:
        return None
    delta = [b - a for a, b in zip(previous.ticks, current.ticks, strict=True)]
    total = sum(delta)
    if min(delta) < 0 or not total:
        return None
    user, nice, system, _, iowait, irq, softirq, steal = delta
    busy = user + nice + system + irq + softirq
    return CpuSample(
        previous.ts,
        current.ts,
        total,
        100 * busy / total,
        100 * iowait / total,
        100 * steal / total,
    )


@dataclass(frozen=True, slots=True)
class Streak:
    start: int
    monotonic: float


@dataclass(slots=True)
class CpuTracker:
    trigger: TriggerConfig
    previous: CpuSnapshot | None = None
    streak: Streak | None = None

    def observe(self, current: CpuSnapshot, *, active: bool) -> tuple[CpuSample | None, int | None]:
        """Return the sample and, only on transition, the start of the completed streak."""
        previous, self.previous = self.previous, current
        sample = cpu_delta(previous, current) if previous is not None else None
        if sample is None or previous is None:
            self.streak = None
            return None, None

        if active:
            matches = sample.busy < self.trigger.recover_below_percent
            minutes = self.trigger.recover_minutes
        else:
            matches = sample.busy > self.trigger.cpu_threshold_percent
            minutes = self.trigger.duration_minutes
        if not matches:
            self.streak = None
            return sample, None

        if self.streak is None:
            self.streak = Streak(previous.ts, previous.monotonic)
        if current.monotonic - self.streak.monotonic < minutes * 60:
            return sample, None
        start, self.streak = self.streak.start, None
        return sample, start
