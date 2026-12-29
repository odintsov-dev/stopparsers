from dataclasses import replace

import pytest

from stopparsers.config import TriggerConfig
from stopparsers.cpu import CpuSample, CpuSnapshot, CpuTracker, cpu_delta, read_cpu

from .conftest import BASE_TS


def snapshot(minute, busy=80):
    ticks = (busy * minute, 0, 0, (100 - busy) * minute, 0, 0, 0, 0)
    return CpuSnapshot(BASE_TS + 60 * minute, 60 * minute, "boot", ticks)


def test_aggregate_counters_exclude_guest_and_separate_wait_and_steal(tmp_path):
    boot = tmp_path / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("boot\n")
    (tmp_path / "stat").write_text("cpu  50 5 10 10 5 5 10 5 20 1\ncpu0 1 1 1 1 1 1 1 1\n")
    current = read_cpu(tmp_path, BASE_TS + 60, 60)
    assert cpu_delta(snapshot(0), current) == CpuSample(BASE_TS, BASE_TS + 60, 100, 80, 5, 5)


@pytest.mark.parametrize("line", ["", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2", "cpu 1 2 3 4 -1 6 7 8"])
def test_invalid_aggregate_counters(tmp_path, line):
    (tmp_path / "stat").write_text(line)
    with pytest.raises(ValueError, match="CPU counters"):
        read_cpu(tmp_path, BASE_TS, 0)


def test_fifteen_full_minutes_and_no_repeated_open():
    tracker = CpuTracker(TriggerConfig())
    assert tracker.observe(snapshot(0), active=False) == (None, None)
    for minute in range(1, 15):
        assert tracker.observe(snapshot(minute), active=False)[1] is None
    assert tracker.observe(snapshot(15), active=False)[1] == BASE_TS
    for minute in range(16, 36):
        assert tracker.observe(snapshot(minute), active=True)[1] is None


@pytest.mark.parametrize(("active", "load", "boundary"), [(False, 80, 75), (True, 60, 65)])
def test_threshold_equality_breaks_both_streaks(active, load, boundary):
    tracker = CpuTracker(TriggerConfig(duration_minutes=2, recover_minutes=2))
    busy = idle = 0
    tracker.observe(snapshot(0), active=active)
    for minute, value in enumerate([load, boundary, load, load], 1):
        busy += value
        idle += 100 - value
        current = replace(snapshot(minute), ticks=(busy, 0, 0, idle, 0, 0, 0, 0))
        _, transition = tracker.observe(current, active=active)
        assert transition == (BASE_TS + 120 if minute == 4 else None)


@pytest.mark.parametrize(
    "bad",
    [
        replace(snapshot(2), monotonic=150.01),
        replace(snapshot(2), monotonic=60),
        replace(snapshot(2), monotonic=0),
        replace(snapshot(2), boot_id="new-boot"),
        replace(snapshot(2), ticks=(160, 0, 0, 19, 0, 0, 0, 0)),
        replace(snapshot(2), ticks=snapshot(1).ticks),
    ],
)
def test_bad_delta_resets_streak_and_uses_new_baseline(bad):
    tracker = CpuTracker(TriggerConfig(duration_minutes=2))
    tracker.observe(snapshot(0), active=False)
    tracker.observe(snapshot(1), active=False)
    assert tracker.streak is not None
    assert tracker.observe(bad, active=False) == (None, None)
    assert tracker.streak is None
    assert tracker.previous == bad


def test_actual_elapsed_time_including_exactly_ninety_seconds():
    tracker = CpuTracker(TriggerConfig(duration_minutes=2))
    tracker.observe(snapshot(0), active=False)
    for minute, elapsed in enumerate((90.0, 119.9, 120.0), 1):
        current = replace(snapshot(minute), ts=BASE_TS + 3600 + minute, monotonic=elapsed)
        sample, transition = tracker.observe(current, active=False)
        assert sample is not None
        assert transition == (BASE_TS if elapsed == 120 else None)
