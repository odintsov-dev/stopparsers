import sqlite3
from dataclasses import replace

import pytest

from stopparsers.config import StorageConfig, TriggerConfig
from stopparsers.cpu import CpuSample, CpuSnapshot, CpuTracker, Streak
from stopparsers.detector import Analysis
from stopparsers.logreader import WindowReport
from stopparsers.storage import Incident, open_storage

from .conftest import BASE_TS


@pytest.fixture
def cfg(tmp_path):
    return StorageConfig(str(tmp_path / "state" / "state.db"), retention_days=1)


def sample(end):
    return CpuSample(end - 60, end, 100, 80, 5, 0)


def test_reopen_migrated_database_and_detect_config_change(cfg):
    trigger = TriggerConfig()
    snapshot = CpuSnapshot(BASE_TS, 60, "boot", (80, 0, 0, 20, 0, 0, 0, 0))
    tracker = CpuTracker(trigger, snapshot, Streak(BASE_TS - 60, 0))
    with open_storage(cfg) as store:
        assert store.load_tracker(trigger) == CpuTracker(trigger)
        store.record(tracker, sample(BASE_TS), {}, None, None)
    with open_storage(cfg) as store:
        assert store.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone() == (
            "2",
        )
        assert store.load_tracker(trigger) == tracker
        changed = replace(trigger, duration_minutes=7)
        assert store.load_tracker(changed) == CpuTracker(changed)
        assert store.active_incident() is None


def test_unknown_schema_cannot_be_opened(cfg):
    with open_storage(cfg) as store, store.db:
        store.db.execute("UPDATE meta SET value='99' WHERE key='schema_version'")
    with pytest.raises(sqlite3.DatabaseError, match="schema version"), open_storage(cfg):
        pytest.fail("unexpected migration")


def test_unique_active_incident_and_rollback_of_entire_tick(cfg):
    tracker = CpuTracker(TriggerConfig())
    with open_storage(cfg) as store:
        opened = store.record(tracker, sample(BASE_TS), {}, None, BASE_TS - 60)
        assert opened == Incident(1, BASE_TS - 60, BASE_TS)
        tracker.streak = Streak(BASE_TS, 100)
        with pytest.raises(sqlite3.IntegrityError):
            store.record(tracker, sample(BASE_TS + 60), {}, None, BASE_TS)
        assert store.active_incident() == opened
        assert store.load_tracker(tracker.trigger).streak is None
        assert store.db.execute("SELECT count(*) FROM cpu_samples").fetchone() == (1,)


def test_retention_keeps_active_and_cascades_after_close(cfg):
    tracker = CpuTracker(TriggerConfig())
    with open_storage(cfg) as store:
        active = store.record(tracker, sample(BASE_TS), {}, None, BASE_TS - 60)
        store.save_analysis(active.id, Analysis(active.started_at, BASE_TS), WindowReport())
        later = BASE_TS + 86401
        store.record(tracker, sample(later), {}, active, None)
        assert store.active_incident() == active
        assert store.has_analysis(active.id)
        assert store.db.execute("SELECT end FROM cpu_samples").fetchall() == [(later,)]
        store.record(tracker, sample(later + 60), {}, active, later)
        assert store.active_incident() is None
        assert store.has_analysis(active.id)
        store.record(tracker, sample(later + 60 + 86401), {}, None, None)
        assert not store.has_analysis(active.id)
        assert store.db.execute("SELECT count(*) FROM incidents").fetchone() == (0,)


def test_migrate_v1_to_v2(cfg):
    from stopparsers.storage import _SCHEMA_V1

    cfg_path = cfg.path
    from pathlib import Path

    Path(cfg_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(cfg_path) as raw:
        raw.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        for stmt in _SCHEMA_V1:
            raw.execute(stmt)
        raw.execute("INSERT INTO meta VALUES ('schema_version', '1')")
        raw.commit()

    with open_storage(cfg) as store:
        assert store.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone() == (
            "2",
        )
        tables = {
            r[0]
            for r in store.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"proposals", "decisions", "batches", "bans", "tg_updates", "audit"} <= tables


def test_proposal_decision_batch_and_ban_retention(cfg):
    tracker = CpuTracker(TriggerConfig())
    with open_storage(cfg) as store:
        active = store.record(tracker, sample(BASE_TS), {}, None, BASE_TS - 60)
        assert active is not None
        prop = store.create_proposal(
            incident_id=active.id,
            token="tok_1",  # noqa: S106
            ips=["198.51.100.1", "198.51.100.2"],
            chat_id=100,
            message_id=50,
            created_at=BASE_TS,
            expires_at=BASE_TS + 1800,
        )
        ok, batch, new_ips = store.decide_proposal(
            proposal_id=prop.id,
            decision="yes",
            user_id=42,
            update_id=10,
            decided_at=BASE_TS + 5,
            ban_expires_at=BASE_TS + 5 + 86400 * 7,
            ips_to_ban=prop.ips,
        )
        assert ok and batch is not None
        assert new_ips == ["198.51.100.1", "198.51.100.2"]

        # Second decision on same proposal is rejected
        ok2, batch2, _ = store.decide_proposal(
            proposal_id=prop.id,
            decision="yes",
            user_id=42,
            update_id=11,
            decided_at=BASE_TS + 6,
            ban_expires_at=BASE_TS + 6 + 86400 * 7,
            ips_to_ban=prop.ips,
        )
        assert not ok2 and batch2 is None
        assert store.active_ban_ips(BASE_TS + 10) == {"198.51.100.1", "198.51.100.2"}

        # Close incident and advance past retention: bans are still active so they stay!
        store.record(tracker, sample(BASE_TS + 60), {}, active, BASE_TS + 60)
        later = BASE_TS + 86400 * 2
        store.record(tracker, sample(later), {}, None, None)
        assert store.active_ban_ips(later) == {"198.51.100.1", "198.51.100.2"}

        # Advance past ban expiration + retention: bans are cleaned up
        way_later = BASE_TS + 86400 * 10
        store.record(tracker, sample(way_later), {}, None, None)
        assert store.db.execute("SELECT count(*) FROM bans").fetchone() == (0,)
