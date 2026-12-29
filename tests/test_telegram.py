"""Tests for stopparsers.telegram."""

from typing import Any

import pytest

from stopparsers.blocker.base import ActiveBan
from stopparsers.config import Config, Secrets, StorageConfig, TriggerConfig
from stopparsers.cpu import CpuSample, CpuTracker
from stopparsers.storage import open_storage
from stopparsers.telegram import TelegramClient, TelegramError, TelegramHandler
from stopparsers.whitelist import Whitelist

BASE_TS = 1_765_000_000


class FakeTelegramClient(TelegramClient):
    def __init__(self, updates: list[dict[str, Any]] | None = None) -> None:
        self._updates = list(updates or [])
        self.sent: list[tuple[int, str, dict[str, Any] | None]] = []
        self.cleared: list[tuple[int, int]] = []
        self.answers: list[tuple[str, str, bool]] = []
        self.next_msg_id = 500

    def get_updates(
        self, *, offset: int | None = None, poll_timeout: int = 20
    ) -> list[dict[str, Any]]:
        if offset is None:
            return list(self._updates)
        return [u for u in self._updates if u["update_id"] >= offset]

    def send_message(
        self, chat_id: int, text: str, reply_markup: dict[str, Any] | None = None
    ) -> int:
        self.sent.append((chat_id, text, reply_markup))
        self.next_msg_id += 1
        return self.next_msg_id

    def edit_message_reply_markup(
        self, chat_id: int, message_id: int, reply_markup: dict[str, Any] | None = None
    ) -> None:
        self.cleared.append((chat_id, message_id))

    def answer_callback_query(
        self, callback_query_id: str, text: str = "", show_alert: bool = False
    ) -> None:
        self.answers.append((callback_query_id, text, show_alert))


class FakeBlocker:
    def __init__(self) -> None:
        self.applied: list[tuple[str, int]] = []
        self.removed: list[str] = []

    def ensure(self) -> None:
        pass

    def apply(self, bans) -> None:
        self.applied.extend(bans)

    def remove(self, ips) -> None:
        self.removed.extend(ips)

    def list(self) -> list[ActiveBan]:
        return [ActiveBan(ip, ttl) for ip, ttl in self.applied if ip not in self.removed]

    def flush(self) -> None:
        self.applied.clear()


def _cb_update(
    update_id: int,
    data: str,
    *,
    user_id: int = 42,
    chat_id: int = 42,
    chat_type: str = "private",
    message_id: int = 100,
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "callback_query": {
            "id": f"cb_{update_id}",
            "from": {"id": user_id},
            "data": data,
            "message": {
                "message_id": message_id,
                "chat": {"id": chat_id, "type": chat_type},
            },
        },
    }


def _msg_update(
    update_id: int,
    text: str,
    *,
    user_id: int = 42,
    chat_id: int = 42,
    chat_type: str = "private",
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {
            "message_id": 200 + update_id,
            "from": {"id": user_id},
            "chat": {"id": chat_id, "type": chat_type},
            "text": text,
        },
    }


@pytest.fixture
def env(tmp_path):
    cfg = Config(storage=StorageConfig(str(tmp_path / "state.db")))
    secrets_cfg = Secrets(
        telegram_bot_token="123:TEST",  # noqa: S106
        telegram_admin_user_id=42,
        telegram_chat_id=42,
    )
    return cfg, secrets_cfg


def _seed_proposal(store, token: str = "tok_abc") -> int:  # noqa: S107
    tracker = CpuTracker(TriggerConfig())
    inc = store.record(
        tracker, CpuSample(BASE_TS - 60, BASE_TS, 100, 80, 0, 0), {}, None, BASE_TS - 60
    )
    assert inc is not None
    prop = store.create_proposal(
        incident_id=inc.id,
        token=token,
        ips=["198.51.100.1", "198.51.100.2", "2001:db8::1"],
        chat_id=42,
        message_id=100,
        created_at=BASE_TS,
        expires_at=BASE_TS + 1800,
    )
    return prop.id


def test_valid_yes_and_parallel_second_yes_and_duplicate_update(env) -> None:
    cfg, secrets_cfg = env
    with open_storage(cfg.storage) as store:
        _seed_proposal(store, "tok_yes")
        client = FakeTelegramClient(
            [
                _cb_update(1, "y:tok_yes"),
                _cb_update(1, "y:tok_yes"),  # duplicate update_id
                _cb_update(2, "y:tok_yes"),  # parallel second Yes
            ]
        )
        blocker = FakeBlocker()
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=client,
            blocker=blocker,
            whitelist=Whitelist(("203.0.113.0/24",)),
        )
        handler.poll_once(BASE_TS + 10)
        assert len(blocker.applied) == 3
        assert {ip for ip, _ in blocker.applied} == {"198.51.100.1", "198.51.100.2", "2001:db8::1"}
        assert (42, 100) in client.cleared


def test_no_foreign_user_wrong_chat_and_expired_produce_zero_bans(env) -> None:
    cfg, secrets_cfg = env
    with open_storage(cfg.storage) as store:
        _seed_proposal(store, "tok_sec")
        client = FakeTelegramClient(
            [
                _cb_update(1, "y:tok_sec", user_id=999),  # foreign user
                _cb_update(2, "y:tok_sec", chat_id=999),  # wrong chat
                _cb_update(3, "y:tok_sec", chat_type="group"),  # non-private
                _cb_update(4, "y:tok_sec", message_id=777),  # wrong message_id
                _cb_update(5, "n:tok_sec"),  # valid No
            ]
        )
        blocker = FakeBlocker()
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=client,
            blocker=blocker,
            whitelist=Whitelist(),
        )
        handler.poll_once(BASE_TS + 10)
        assert blocker.applied == []
        assert store.active_bans(BASE_TS + 10) == []


def test_silence_expires_proposal_and_clears_buttons(env) -> None:
    cfg, secrets_cfg = env
    with open_storage(cfg.storage) as store:
        _seed_proposal(store, "tok_exp")
        client = FakeTelegramClient([_cb_update(1, "y:tok_exp")])
        blocker = FakeBlocker()
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=client,
            blocker=blocker,
            whitelist=Whitelist(),
        )
        handler.expire_proposals(BASE_TS + 1801)
        handler.poll_once(BASE_TS + 1802)
        assert blocker.applied == []
        assert (42, 100) in client.cleared


def test_show_ip_pagination_and_commands(env) -> None:
    cfg, secrets_cfg = env
    with open_storage(cfg.storage) as store:
        _seed_proposal(store, "tok_cmd")
        client = FakeTelegramClient(
            [
                _cb_update(1, "s:tok_cmd:0"),
                _cb_update(2, "y:tok_cmd"),
                _msg_update(3, "/status"),
                _msg_update(4, "/bans"),
                _msg_update(5, "/unban 198.51.100.1"),
                _msg_update(6, "/unban_batch 1"),
                _msg_update(7, "/test"),
            ]
        )
        blocker = FakeBlocker()
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=client,
            blocker=blocker,
            whitelist=Whitelist(),
        )
        handler.poll_once(BASE_TS + 10)
        assert "198.51.100.1" in blocker.removed
        assert "198.51.100.2" in blocker.removed
        assert store.active_bans(BASE_TS + 11) == []
        assert any(
            "Test alert OK" in text or "Тестовое уведомление" in text for _, text, _ in client.sent
        )


def test_telegram_client_unavailable_raises_telegram_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TelegramClient(Config().telegram, "999:SECRET")

    def boom(*args, **kwargs):
        raise TelegramError("network down")

    monkeypatch.setattr(client, "_call", boom)
    with pytest.raises(TelegramError):
        client.get_updates()


def test_telegram_unban_batch_blocker_failure_keeps_db_state(env) -> None:
    from stopparsers.blocker.base import BlockerError

    cfg, secrets_cfg = env
    with open_storage(cfg.storage) as store:
        _seed_proposal(store, "tok_ub_fail")
        client = FakeTelegramClient([_cb_update(1, "y:tok_ub_fail")])
        blocker = FakeBlocker()
        handler = TelegramHandler(
            cfg=cfg,
            secrets_cfg=secrets_cfg,
            storage=store,
            client=client,
            blocker=blocker,
            whitelist=Whitelist(),
        )
        handler.poll_once(BASE_TS + 10)
        assert store.active_ban_ips(BASE_TS + 11) == {"198.51.100.1", "198.51.100.2", "2001:db8::1"}

        def fail_remove(_ips):
            raise BlockerError("nft error")

        blocker.remove = fail_remove  # type: ignore[method-assign]
        client._updates.append(_msg_update(2, "/unban_batch 1"))
        handler.poll_once(BASE_TS + 12)
        assert store.active_ban_ips(BASE_TS + 13) == {"198.51.100.1", "198.51.100.2", "2001:db8::1"}
