import logging
from dataclasses import replace

from stopparsers.ai import MAX_COMMENT_LENGTH, AiCommenter, build_summary_prompt
from stopparsers.asn import AsnInfo
from stopparsers.config import AIConfig, Config, LogsConfig, Secrets, StorageConfig
from stopparsers.daemon import Monitor
from stopparsers.detector import Analysis, Candidate
from stopparsers.http import HttpError
from stopparsers.logreader import WindowReport
from stopparsers.storage import open_storage
from stopparsers.telegram import TelegramClient, TelegramHandler
from stopparsers.whitelist import Whitelist

from .conftest import BASE_TS, combined_line, write_process


def _sample_analysis() -> tuple[Analysis, WindowReport]:
    analysis = Analysis(
        start=BASE_TS,
        end=BASE_TS + 900,
        requests=120,
        filter_requests=80,
        filter_2xx=70,
        filter_3xx=2,
        filter_blocked=5,
        filter_5xx=3,
        ips_total=25,
        ips_with_filters=12,
        candidates=[
            Candidate(
                ip="203.0.113.55",
                filter_requests=8,
                combos=4,
                multi_value=3,
                s2xx=7,
                s3xx=0,
                blocked=1,
                s5xx=0,
                static=0,
                total=10,
                user_agent="Mozilla/5.0 FakeBot",
                first_ts=BASE_TS,
                last_ts=BASE_TS + 50,
                fake_bot=True,
            ),
            Candidate(
                ip="2001:db8::99",
                filter_requests=4,
                combos=2,
                multi_value=1,
                s2xx=4,
                s3xx=0,
                blocked=0,
                s5xx=0,
                static=0,
                total=5,
                user_agent="Mozilla/5.0",
                first_ts=BASE_TS,
                last_ts=BASE_TS + 50,
            ),
        ],
        weak=[
            Candidate(
                ip="192.0.2.77",
                filter_requests=1,
                combos=1,
                multi_value=0,
                s2xx=1,
                s3xx=0,
                blocked=0,
                s5xx=0,
                static=0,
                total=1,
                user_agent="curl/8.0",
                first_ts=BASE_TS,
                last_ts=BASE_TS + 10,
                weak_reason="few_requests",
            )
        ],
        excluded=[("198.51.100.12", "verified_bot")],
    )
    report = WindowReport(files=["access.log"], bytes_read=5000, lines_in_window=120)
    return analysis, report


class _FakeHttp:
    def __init__(self, response: object) -> None:
        self.response = response
        self.calls: list[tuple[str, dict, dict, float | None]] = []

    def post_json(self, url, payload, *, headers=None, timeout=None):
        self.calls.append((url, payload, dict(headers or {}), timeout))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def test_build_prompt_anonymizes_ips_by_default():
    analysis, report = _sample_analysis()
    system, user = build_summary_prompt(
        site_name="example.com",
        incident_id=7,
        busy=88.5,
        iowait=1.2,
        steal=0.4,
        groups={"php-fpm": 42.0, "mysqld": 18.0},
        analysis=analysis,
        report=report,
        batch_ips=["203.0.113.55", "2001:db8::99"],
        asn_summary=[(AsnInfo(64496, "Example ISP", "US"), 2)],
        language="en",
        send_raw_ips=False,
    )
    assert "anonymized" in system
    assert "203.0.113.55" not in user
    assert "2001:db8::99" not in user
    assert "192.0.2.77" not in user
    assert "198.51.100.12" not in user
    assert "AS64496 Example ISP (US) (2)" in user
    assert "fake_bots: 1" in user
    assert "multi_value_filter_hits: 4" in user

    _, user_with_ips = build_summary_prompt(
        site_name="example.com",
        incident_id=7,
        busy=88.5,
        iowait=1.2,
        steal=0.4,
        groups={"php-fpm": 42.0},
        analysis=analysis,
        report=report,
        batch_ips=["203.0.113.55", "2001:db8::99"],
        send_raw_ips=True,
    )
    assert "sample_candidate_ips: 203.0.113.55, 2001:db8::99" in user_with_ips


def test_ai_disabled_makes_no_http_call():
    http = _FakeHttp({"choices": [{"message": {"content": "should not be used"}}]})
    commenter = AiCommenter(AIConfig(enabled=False), http_client=http)  # type: ignore[arg-type]
    analysis, report = _sample_analysis()
    res = commenter.comment(
        site_name="example.com",
        incident_id=1,
        busy=80.0,
        iowait=0.0,
        steal=0.0,
        groups={},
        analysis=analysis,
        report=report,
    )
    assert res is None
    assert http.calls == []


def test_ai_request_headers_truncation_and_ollama_no_key():
    long_reply = "A" * (MAX_COMMENT_LENGTH + 100)
    http = _FakeHttp({"choices": [{"message": {"content": f"  {long_reply}\n  "}}]})
    cfg = AIConfig(
        enabled=True,
        base_url="https://api.example.com/v1/",
        model="test-model",
        timeout_seconds=12,
        max_tokens=150,
        extra_headers={"HTTP-Referer": "https://example.com", "X-Title": "stopparsers"},
    )
    commenter = AiCommenter(cfg, api_key="sk-secret-key", http_client=http)  # type: ignore[arg-type]
    analysis, report = _sample_analysis()
    text = commenter.comment(
        site_name="example.com",
        incident_id=2,
        busy=90.0,
        iowait=1.0,
        steal=0.0,
        groups={"php-fpm": 50.0},
        analysis=analysis,
        report=report,
    )
    assert text is not None
    assert len(text) == MAX_COMMENT_LENGTH
    assert text.endswith("…")
    url, payload, headers, timeout = http.calls[0]
    assert url == "https://api.example.com/v1/chat/completions"
    assert payload["model"] == "test-model"
    assert payload["max_tokens"] == 150
    assert headers["Authorization"] == "Bearer sk-secret-key"
    assert headers["HTTP-Referer"] == "https://example.com"
    assert timeout == 12.0

    # Without API key (e.g. local Ollama), Authorization header is omitted
    ollama_http = _FakeHttp({"choices": [{"message": {"content": "Looks like filter scraping."}}]})
    ollama = AiCommenter(
        AIConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:7b"),
        api_key=None,
        http_client=ollama_http,  # type: ignore[arg-type]
    )
    assert (
        ollama.comment(
            site_name="example.com",
            incident_id=3,
            busy=85.0,
            iowait=0.0,
            steal=0.0,
            groups={},
            analysis=analysis,
            report=report,
        )
        == "Looks like filter scraping."
    )
    assert "Authorization" not in ollama_http.calls[0][2]


def test_ai_errors_return_none_and_mask_secrets(caplog):
    caplog.set_level(logging.WARNING)
    secret = "sk-very-secret-12345"
    http = _FakeHttp(HttpError(f"HTTP 500 with {secret}", status=500))
    commenter = AiCommenter(
        AIConfig(enabled=True, model="test-model"),
        api_key=secret,
        http_client=http,  # type: ignore[arg-type]
    )
    analysis, report = _sample_analysis()
    assert (
        commenter.comment(
            site_name="example.com",
            incident_id=1,
            busy=85.0,
            iowait=0.0,
            steal=0.0,
            groups={},
            analysis=analysis,
            report=report,
        )
        is None
    )
    assert secret not in caplog.text

    bad_http = _FakeHttp({"choices": []})
    bad_commenter = AiCommenter(
        AIConfig(enabled=True, model="test-model"),
        http_client=bad_http,  # type: ignore[arg-type]
    )
    assert (
        bad_commenter.comment(
            site_name="example.com",
            incident_id=1,
            busy=85.0,
            iowait=0.0,
            steal=0.0,
            groups={},
            analysis=analysis,
            report=report,
        )
        is None
    )


def test_daemon_adds_ai_comment_and_asn_without_affecting_proposal(tmp_path):
    proc = tmp_path / "proc"
    boot = proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("boot")
    asn_file = tmp_path / "asn.tsv"
    asn_file.write_text(
        "203.0.113.0\t203.0.113.255\t64496\tUS\tExample Proxy Net\n", encoding="utf-8"
    )
    log_path = tmp_path / "access.log"
    log_path.write_text(
        "".join(combined_line("203.0.113.5", BASE_TS + i, f"/?filter_c={i}") for i in range(4)),
        encoding="utf-8",
    )

    class FakeTgClient(TelegramClient):
        def __init__(self) -> None:
            self.sent: list[tuple[int, str, dict | None]] = []

        def get_updates(self, *, offset=None, poll_timeout=20):
            return []

        def send_message(self, chat_id, text, reply_markup=None):
            self.sent.append((chat_id, text, reply_markup))
            return 1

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

    cfg = Config(
        language="en",
        logs=LogsConfig(access_log=str(log_path)),
        storage=StorageConfig(path=str(tmp_path / "state.db")),
        ai=AIConfig(enabled=True, model="test-model"),
    )
    cfg = replace(cfg, asn=replace(cfg.asn, db_path=str(asn_file)))
    ai_http = _FakeHttp({"choices": [{"message": {"content": "Likely catalog filter scraping."}}]})
    ai_commenter = AiCommenter(cfg.ai, http_client=ai_http)  # type: ignore[arg-type]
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
        monitor = Monitor(
            cfg,
            store,
            proc,
            telegram_client=tg_client,
            telegram_handler=handler,
            ai_commenter=ai_commenter,
        )
        for minute in range(16):
            busy = 80 * minute
            (proc / "stat").write_text(f"cpu {busy} 0 0 {100 * minute - busy} 0 0 0 0 0 0\n")
            write_process(proc, 123, "php-fpm8.3", 25 * minute, 5 * minute)
            monitor.tick(BASE_TS + 60 * minute, 60 * minute)

        assert len(tg_client.sent) == 1
        _chat_id, text, markup = tg_client.sent[0]
        assert "ASN: AS64496 Example Proxy Net (US) (1)" in text
        assert "AI: Likely catalog filter scraping." in text
        assert markup is not None
        assert markup["inline_keyboard"][0][0]["text"] == "Yes, 1"
        # Prompt sent to AI was anonymized
        sent_user_prompt = ai_http.calls[0][1]["messages"][1]["content"]
        assert "203.0.113.5" not in sent_user_prompt
