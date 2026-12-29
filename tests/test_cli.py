import json
import os
import signal
import sqlite3

import pytest

from stopparsers import __main__ as cli
from stopparsers.__main__ import main, parse_duration

from .conftest import BASE_TS, combined_line


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "local_addresses", set)
    log = tmp_path / "access.log"
    lines = [combined_line("192.0.2.50", BASE_TS - 60, "/")]
    for i in range(6):
        lines.append(combined_line("203.0.113.5", BASE_TS + i, f"/shop/?filter_color=c{i}"))
    lines.append(combined_line("198.51.100.7", BASE_TS + 10, "/shop/?filter_size=xl"))
    for i in range(4):
        lines.append(combined_line("10.0.0.1", BASE_TS + 20 + i, f"/shop/?filter_a={i}"))
    lines.append(combined_line("203.0.113.9", BASE_TS + 1000, "/shop/?filter_color=late"))
    log.write_text("".join(lines))
    os.utime(log, (BASE_TS + 1000, BASE_TS + 1000))
    config = tmp_path / "config.toml"
    config.write_text(
        f'site_name = "shop.example"\ntimezone = "Europe/Moscow"\n'
        f'[logs]\naccess_log = "{log.as_posix()}"\n'
    )
    return config


def test_analyze_json(setup, capsys):
    code = main(
        [
            "analyze",
            "--config",
            str(setup),
            "--from",
            "2026-12-16 11:00",
            "--to",
            "2026-12-16 11:15",
            "--json",
        ]
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["window"]["complete"] is True
    assert [c["ip"] for c in out["candidates"]] == ["203.0.113.5"]
    assert [c["ip"] for c in out["weak"]] == ["198.51.100.7"]
    assert out["excluded"] == [{"ip": "10.0.0.1", "reason": "special"}]
    assert out["totals"]["filter_requests"] == 11


def test_analyze_text_report(setup, capsys):
    code = main(
        [
            "analyze",
            "--config",
            str(setup),
            "--from",
            "2026-12-16 11:00",
            "--to",
            "2026-12-16 11:15",
            "--show-weak",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "shop.example" in out
    assert "2026-12-16 11:00–11:15" in out
    assert "Кандидаты в бан: 1" in out
    assert "203.0.113.5" in out
    assert "198.51.100.7" in out


def test_config_error_exit_code(tmp_path, capsys):
    assert main(["analyze", "--config", str(tmp_path / "nope.toml"), "--last", "15m"]) == 2
    assert "config file not found" in capsys.readouterr().err


def test_bad_window(setup, capsys):
    args = ["analyze", "--config", str(setup), "--from", "2026-12-16 11:15", "--to", "11:00"]
    assert main(args) == 2
    args = ["analyze", "--config", str(setup), "--last", "15m", "--to", "2026-12-16 11:00"]
    assert main(args) == 2


def test_bad_format_exit_code(setup):
    assert main(["analyze", "--config", str(setup), "--last", "1h", "--format", "$status"]) == 2


def test_parse_duration():
    assert parse_duration("15m") == 900
    assert parse_duration("2h") == 7200
    with pytest.raises(Exception, match="invalid duration"):
        parse_duration("0m")


def test_run_uses_config_and_restores_signal_handler(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text("[trigger]\nduration_minutes = 2\n")
    previous = signal.getsignal(signal.SIGTERM)
    calls = []

    def monitor(cfg, *, wait, secrets_path=None):
        calls.append(cfg.trigger.duration_minutes)
        assert not wait(0)
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        handler(signal.SIGTERM, None)
        assert wait(0)

    monkeypatch.setattr(cli, "run", monitor)
    assert main(["run", "--config", str(config)]) == 0
    assert calls == [2]
    assert signal.getsignal(signal.SIGTERM) == previous


def test_run_reports_storage_failure_without_leaking_details(tmp_path, monkeypatch, caplog):
    config = tmp_path / "config.toml"
    config.write_text("")

    def fail(cfg, *, wait, secrets_path=None):
        raise sqlite3.OperationalError("sensitive details")

    monkeypatch.setattr(cli, "run", fail)
    assert main(["run", "--config", str(config)]) == 1
    assert "OperationalError" in caplog.text
    assert "sensitive details" not in caplog.text


def test_cli_bans_unban_flush_restore_and_status(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "state.db"
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(f'[storage]\npath = "{db_path.as_posix()}"\n')

    from stopparsers.blocker.base import ActiveBan
    from stopparsers.config import StorageConfig, TriggerConfig
    from stopparsers.cpu import CpuSample, CpuTracker
    from stopparsers.storage import open_storage

    now = int(__import__("time").time())
    with open_storage(StorageConfig(str(db_path))) as store:
        inc = store.record(
            CpuTracker(TriggerConfig()),
            CpuSample(now - 60, now, 100, 80, 0, 0),
            {},
            None,
            now - 60,
        )
        assert inc is not None
        prop = store.create_proposal(
            incident_id=inc.id,
            token="tok_cli",  # noqa: S106
            ips=["198.51.100.10", "2001:db8::10"],
            chat_id=1,
            message_id=1,
            created_at=now,
            expires_at=now + 1800,
        )
        store.decide_proposal(
            proposal_id=prop.id,
            decision="yes",
            user_id=1,
            update_id=1,
            decided_at=now,
            ban_expires_at=now + 3600,
            ips_to_ban=prop.ips,
        )

    class FakeCliBlocker:
        def __init__(self) -> None:
            self.applied: list[tuple[str, int]] = []
            self.removed: list[str] = []
            self.flushed: bool = False

        def ensure(self) -> None:
            pass

        def apply(self, bans) -> None:
            self.applied.extend(bans)

        def remove(self, ips) -> None:
            self.removed.extend(ips)

        def list(self) -> list[ActiveBan]:
            return []

        def flush(self) -> None:
            self.flushed = True

    fake_blocker = FakeCliBlocker()
    monkeypatch.setattr(cli, "_make_blocker", lambda ports: fake_blocker)

    assert main(["status", "--config", str(cfg_path)]) == 0
    assert "active_bans: 2" in capsys.readouterr().out

    assert main(["bans", "--config", str(cfg_path), "--json"]) == 0
    bans_json = json.loads(capsys.readouterr().out)
    assert {b["ip"] for b in bans_json} == {"198.51.100.10", "2001:db8::10"}

    assert main(["restore", "--config", str(cfg_path)]) == 0
    assert "Restored 2 active ban(s)" in capsys.readouterr().out
    assert {ip for ip, _ in fake_blocker.applied} == {"198.51.100.10", "2001:db8::10"}
    assert all(0 < ttl <= 3600 for _, ttl in fake_blocker.applied)

    assert main(["unban", "198.51.100.10", "--config", str(cfg_path)]) == 0
    assert "198.51.100.10" in fake_blocker.removed

    assert main(["flush", "--config", str(cfg_path)]) == 0
    assert fake_blocker.flushed is True

    assert main(["bans", "--config", str(cfg_path)]) == 0
    assert "No active bans." in capsys.readouterr().out


def test_unban_batch_blocker_failure_keeps_db_state(tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(f'[storage]\npath = "{db_path.as_posix()}"\n')

    from stopparsers.blocker.base import BlockerError
    from stopparsers.config import StorageConfig, TriggerConfig
    from stopparsers.cpu import CpuSample, CpuTracker
    from stopparsers.storage import open_storage

    now = int(__import__("time").time())
    with open_storage(StorageConfig(str(db_path))) as store:
        inc = store.record(
            CpuTracker(TriggerConfig()),
            CpuSample(now - 60, now, 100, 80, 0, 0),
            {},
            None,
            now - 60,
        )
        assert inc is not None
        prop = store.create_proposal(
            incident_id=inc.id,
            token="tok_fail_ub",  # noqa: S106
            ips=["198.51.100.10"],
            chat_id=1,
            message_id=1,
            created_at=now,
            expires_at=now + 1800,
        )
        store.decide_proposal(
            proposal_id=prop.id,
            decision="yes",
            user_id=1,
            update_id=1,
            decided_at=now,
            ban_expires_at=now + 3600,
            ips_to_ban=prop.ips,
        )

    class FailingBlocker:
        def ensure(self) -> None:
            pass

        def apply(self, bans) -> None:
            pass

        def remove(self, ips) -> None:
            raise BlockerError("nft permission denied")

        def list(self):
            return []

        def flush(self) -> None:
            pass

    monkeypatch.setattr(cli, "_make_blocker", lambda ports: FailingBlocker())
    assert main(["unban-batch", "1", "--config", str(cfg_path)]) == 1
    with open_storage(StorageConfig(str(db_path))) as store:
        assert store.active_ban_ips(now + 1) == {"198.51.100.10"}
