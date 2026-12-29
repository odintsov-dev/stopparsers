import json
import logging
import os
from dataclasses import replace

import pytest

from stopparsers.config import Config, ConfigError, LogsConfig, StorageConfig, TriggerConfig
from stopparsers.daemon import Monitor, run
from stopparsers.logreader import WindowReader
from stopparsers.storage import Incident, open_storage

from .conftest import BASE_TS, combined_line, write_process


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    boot = root / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("boot")
    write_cpu(root, 0)
    return root


@pytest.fixture
def cfg(tmp_path):
    return Config(
        logs=LogsConfig(access_log=str(tmp_path / "access.log")),
        storage=StorageConfig(path=str(tmp_path / "state.db")),
    )


def write_cpu(proc, minute, busy=None):
    if busy is None:
        busy = 80 * minute
    (proc / "stat").write_text(f"cpu {busy} 0 0 {100 * minute - busy} 0 0 0 0 0 0\n")
    write_process(proc, 123, "php-fpm8.3", 25 * minute, 5 * minute)


def tick(monitor, minute, busy=None):
    write_cpu(monitor.proc, minute, busy)
    monitor.tick(BASE_TS + 60 * minute, 60 * minute)


def write_log(path, lines):
    path.write_text("".join(lines))
    os.utime(path, (BASE_TS + 1000, BASE_TS + 1000))


def test_full_incident_restart_recovery_and_second_wave(cfg, proc, tmp_path, caplog, monkeypatch):
    caplog.set_level(logging.INFO)
    windows = []
    read = WindowReader.read

    def trace(self, start, end, report):
        windows.append((start, end))
        return read(self, start, end, report)

    monkeypatch.setattr(WindowReader, "read", trace)
    cfg = replace(cfg, whitelist=replace(cfg.whitelist, networks=("198.51.100.0/24",)))
    write_log(
        tmp_path / "access.log",
        [
            combined_line("192.0.2.1", BASE_TS - 1, "/"),
            *[
                combined_line("203.0.113.5", BASE_TS + i, f"/?filter_c={i}", ua="private-ua")
                for i in range(3)
            ],
            combined_line("198.51.100.7", BASE_TS + 30, "/?filter_c=excluded"),
            combined_line("192.0.2.1", BASE_TS + 899, "/?filter_c=weak"),
            combined_line("192.0.2.1", BASE_TS + 900, "/?filter_c=late"),
        ],
    )
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        for minute in range(14):
            tick(monitor, minute)
        assert not windows
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        tick(monitor, 14)
        assert not windows
        tick(monitor, 15)
        assert store.active_incident() == Incident(1, BASE_TS, BASE_TS + 900)
        assert windows == [(BASE_TS, BASE_TS + 900)]
        groups = store.db.execute("SELECT groups_json FROM incidents").fetchone()[0]
        assert json.loads(groups) == {"php-fpm": 30}
        assert store.db.execute("SELECT requests, complete FROM analyses").fetchall() == [(5, 1)]
        assert store.db.execute(
            "SELECT ip, weak_reason FROM candidates ORDER BY ip"
        ).fetchall() == [("192.0.2.1", "few_requests"), ("203.0.113.5", None)]

    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        monitor.resume()
        tick(monitor, 16)
        busy = 16 * 80
        for minute in range(17, 21):
            busy += 60
            tick(monitor, minute, busy)
        assert store.active_incident().id == 1
        assert len(windows) == 1
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        monitor.resume()
        busy += 60
        tick(monitor, 21, busy)
        assert store.active_incident() is None
        for minute in range(22, 37):
            busy += 80
            tick(monitor, minute, busy)
        assert store.active_incident() == Incident(2, BASE_TS + 1260, BASE_TS + 2160)
        assert windows == [(BASE_TS, BASE_TS + 900), (BASE_TS + 1260, BASE_TS + 2160)]
        assert store.db.execute("SELECT count(*) FROM cpu_samples").fetchone() == (36,)
    assert caplog.text.count("Incident 1 opened") == 1
    assert caplog.text.count("Incident 1 closed") == 1
    assert "candidates=1 weak=1 excluded=1" in caplog.text
    assert "203.0.113.5" not in caplog.text
    assert "filter_c=" not in caplog.text
    assert "private-ua" not in caplog.text
    assert b"private-ua" not in (tmp_path / "state.db").read_bytes()


def test_resume_interrupted_scan_does_not_repeat_open(cfg, proc, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    cfg = replace(cfg, trigger=TriggerConfig(duration_minutes=1))
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        tick(monitor, 0)

        def interrupt(*args):
            raise KeyboardInterrupt

        monkeypatch.setattr(monitor.reader, "read", interrupt)
        with pytest.raises(KeyboardInterrupt):
            tick(monitor, 1)
        assert store.active_incident().id == 1
        assert not store.has_analysis(1)
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        monitor.resume()
        monitor.resume()
        tick(monitor, 2)
        assert store.has_analysis(1)
    assert caplog.text.count("Incident 1 opened") == 1
    assert caplog.text.count("Incident 1 analysis complete=False reasons=no_files") == 1


def test_cpu_failure_breaks_streak_across_restart(cfg, proc):
    cfg = replace(cfg, trigger=TriggerConfig(duration_minutes=2))
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        tick(monitor, 0)
        tick(monitor, 1)
        (proc / "stat").write_text("bad counters")
        monitor.tick(BASE_TS + 70, 70)
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        tick(monitor, 2)
        tick(monitor, 3)
        assert store.active_incident() is None
        tick(monitor, 4)
        assert store.active_incident().started_at == BASE_TS + 120


def test_wait_uses_monotonic_clock_and_accounts_for_work(cfg, proc, tmp_path, caplog):
    caplog.set_level(logging.INFO)
    cfg = replace(cfg, trigger=TriggerConfig(duration_minutes=1))
    write_log(tmp_path / "access.log", [combined_line("192.0.2.1", BASE_TS, "/cart/")])
    times = iter([0.0, 0.25, 60.0, 64.0])
    epochs = iter([BASE_TS, BASE_TS + 60])
    delays = []

    def wait(delay):
        delays.append(delay)
        write_cpu(proc, 1)
        return len(delays) == 2

    run(cfg, proc=proc, monotonic=lambda: next(times), now=lambda: next(epochs), wait=wait)
    assert delays == [59.75, 56.0]
    assert "complete=True" in caplog.text
    assert "requests=1 filters=0 candidates=0" in caplog.text


def test_unreadable_window_is_diagnostic_and_monitor_continues(cfg, proc, monkeypatch, caplog):
    def denied(*args):
        raise PermissionError("private path")

    cfg = replace(cfg, trigger=TriggerConfig(duration_minutes=1, recover_minutes=1))
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        monkeypatch.setattr(monitor.reader, "read", denied)
        tick(monitor, 0)
        tick(monitor, 1)
        assert store.db.execute("SELECT complete FROM analyses").fetchone() == (0,)
        tick(monitor, 2, 100)
        assert store.active_incident() is None
    assert "read_error" in caplog.text
    assert "private path" not in caplog.text


def test_missing_proc_fails_before_creating_database(cfg, tmp_path):
    with pytest.raises(ConfigError, match="/proc/stat"):
        run(cfg, proc=tmp_path, wait=lambda _: True)
    assert not (tmp_path / "state.db").exists()


@pytest.mark.parametrize("path", ["", ":memory:"])
def test_daemon_requires_persistent_storage(cfg, proc, path):
    transient = replace(cfg, storage=StorageConfig(path=path))
    with pytest.raises(ConfigError, match=r"storage\.path"):
        run(transient, proc=proc, wait=lambda _: True, now=lambda: BASE_TS, monotonic=lambda: 0)


def test_backwards_wall_clock_does_not_produce_a_complete_empty_analysis(cfg, proc, tmp_path):
    cfg = replace(cfg, trigger=TriggerConfig(duration_minutes=1))
    write_log(tmp_path / "access.log", [combined_line("192.0.2.1", BASE_TS - 60, "/")])
    with open_storage(cfg.storage) as store:
        monitor = Monitor(cfg, store, proc)
        tick(monitor, 0)
        write_cpu(proc, 1)
        monitor.tick(BASE_TS - 5, 60)
        assert store.active_incident() is not None
        assert store.db.execute("SELECT complete, reasons_json FROM analyses").fetchone() == (
            0,
            '["invalid_window"]',
        )


def test_daemon_sends_telegram_proposal_and_clears_on_close(cfg, proc, tmp_path):
    from stopparsers.config import Secrets
    from stopparsers.telegram import TelegramClient, TelegramHandler
    from stopparsers.whitelist import Whitelist

    class FakeTgClient(TelegramClient):
        def __init__(self) -> None:
            self.sent: list[tuple[int, str, dict | None]] = []
            self.cleared: list[tuple[int, int]] = []
            self.msg_id = 10

        def get_updates(self, *, offset=None, poll_timeout=20):
            return []

        def send_message(self, chat_id, text, reply_markup=None):
            self.sent.append((chat_id, text, reply_markup))
            self.msg_id += 1
            return self.msg_id

        def edit_message_reply_markup(self, chat_id, message_id, reply_markup=None):
            self.cleared.append((chat_id, message_id))

    class NoopBlocker:
        def ensure(self) -> None:
            pass

        def apply(self, bans) -> None:
            pass

        def remove(self, ips) -> None:
            pass

        def list(self):
            return []

        def flush(self) -> None:
            pass

    write_log(
        tmp_path / "access.log",
        [combined_line("203.0.113.5", BASE_TS + i, f"/?filter_c={i}") for i in range(4)],
    )
    tg_client = FakeTgClient()
    secrets_cfg = Secrets(
        telegram_bot_token="123:TEST",  # noqa: S106
        telegram_admin_user_id=42,
        telegram_chat_id=42,
    )
    with open_storage(cfg.storage) as store:
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=tg_client,
            blocker=NoopBlocker(),
            whitelist=Whitelist(),
        )
        monitor = Monitor(cfg, store, proc, telegram_client=tg_client, telegram_handler=handler)
        for minute in range(16):
            tick(monitor, minute)
        assert len(tg_client.sent) == 1
        assert tg_client.sent[0][2] is not None  # inline keyboard present
        busy = 15 * 80
        for minute in range(16, 22):
            busy += 60
            tick(monitor, minute, busy)
        assert len(tg_client.sent) == 2  # closing message
        assert (42, 11) in tg_client.cleared  # buttons cleared on close


def test_daemon_resume_uses_stored_cpu_and_groups_in_telegram_alert(cfg, proc, tmp_path):
    from stopparsers.config import Secrets
    from stopparsers.cpu import CpuSample, CpuTracker
    from stopparsers.telegram import TelegramClient, TelegramHandler
    from stopparsers.whitelist import Whitelist

    class FakeTgClient(TelegramClient):
        def __init__(self) -> None:
            self.sent: list[tuple[int, str, dict | None]] = []

        def get_updates(self, *, offset=None, poll_timeout=20):
            return []

        def send_message(self, chat_id, text, reply_markup=None):
            self.sent.append((chat_id, text, reply_markup))
            return 77

        def edit_message_reply_markup(self, chat_id, message_id, reply_markup=None):
            pass

    class NoopBlocker:
        def ensure(self) -> None:
            pass

        def apply(self, bans) -> None:
            pass

        def remove(self, ips) -> None:
            pass

        def list(self):
            return []

        def flush(self) -> None:
            pass

    write_log(
        tmp_path / "access.log",
        [combined_line("203.0.113.5", BASE_TS + i, f"/?filter_c={i}") for i in range(4)],
    )
    tg_client = FakeTgClient()
    secrets_cfg = Secrets(
        telegram_bot_token="123:TEST",  # noqa: S106
        telegram_admin_user_id=42,
        telegram_chat_id=42,
    )
    with open_storage(cfg.storage) as store:
        opened = store.record(
            CpuTracker(cfg.trigger),
            CpuSample(BASE_TS + 840, BASE_TS + 900, 1000, 88.5, 2.0, 1.0),
            {"php-fpm": 42.0},
            None,
            BASE_TS,
        )
        assert opened is not None
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=tg_client,
            blocker=NoopBlocker(),
            whitelist=Whitelist(),
        )
        monitor = Monitor(cfg, store, proc, telegram_client=tg_client, telegram_handler=handler)
        monitor.resume()
        assert len(tg_client.sent) == 1
        text = tg_client.sent[0][1]
        assert "88.5%" in text
        assert "php-fpm 42%" in text
