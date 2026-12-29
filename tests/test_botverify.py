import threading
import time

from stopparsers.botverify import (
    REASON_VERIFIED_BOT,
    BotVerifier,
    _run_with_timeout,
    is_claimed_bot,
    parse_ip_prefixes,
)
from stopparsers.config import DetectorConfig
from stopparsers.detector import Detector
from stopparsers.logformat import LogRecord
from stopparsers.whitelist import Whitelist, parse_ip

from .conftest import BASE_TS


def test_parse_ip_prefixes():
    payload = {
        "prefixes": [
            {"ipv4Prefix": "192.0.2.0/24"},
            {"ipv6Prefix": "2001:db8::/32"},
            {"ipv4Prefix": "not-a-cidr"},
        ]
    }
    nets = parse_ip_prefixes(payload)
    assert len(nets) == 2
    assert parse_ip("192.0.2.55") in nets[0]
    assert parse_ip("2001:db8::1") in nets[1]


def test_rdns_and_forward_dns_verified():
    calls = {"rev": 0, "fwd": 0}
    now = [100.0]

    def rev(ip: str) -> str | None:
        calls["rev"] += 1
        return "crawl-198-51-100-10.googlebot.com." if ip == "198.51.100.10" else None

    def fwd(host: str) -> list[str]:
        calls["fwd"] += 1
        assert host == "crawl-198-51-100-10.googlebot.com"
        return ["198.51.100.10"]

    verifier = BotVerifier(
        reverse_dns=rev,
        forward_dns=fwd,
        monotonic=lambda: now[0],
        load_lists=False,
    )
    addr = parse_ip("198.51.100.10")
    assert addr is not None
    res = verifier.check(addr, "Mozilla/5.0 (compatible; Googlebot/2.1)")
    assert res.verified is True
    assert res.bot_name == "googlebot"
    assert res.fake_bot is False
    assert res.source == "rdns"

    # Cached within TTL
    res2 = verifier.check(addr, "Googlebot")
    assert res2.verified is True
    assert calls == {"rev": 1, "fwd": 1}

    # Expired after TTL
    now[0] += 86401.0
    verifier.check(addr, "Googlebot")
    assert calls == {"rev": 2, "fwd": 2}


def test_spoofed_forward_dns_is_rejected_and_marked_fake():
    verifier = BotVerifier(
        reverse_dns=lambda _ip: "crawl.yandex.ru",
        forward_dns=lambda _host: ["203.0.113.99"],  # mismatch!
        load_lists=False,
    )
    addr = parse_ip("198.51.100.20")
    assert addr is not None
    res = verifier.check(addr, "Mozilla/5.0 (compatible; YandexBot/3.0)")
    assert res.verified is False
    assert res.fake_bot is True
    assert res.bot_name == "yandexbot"


def test_non_bot_rdns_with_claimed_ua_is_fake_bot():
    verifier = BotVerifier(
        reverse_dns=lambda _ip: "dsl-192-0-2-5.isp.example.com",
        forward_dns=lambda _host: ["192.0.2.5"],
        load_lists=False,
    )
    addr = parse_ip("192.0.2.5")
    assert addr is not None
    res = verifier.check(addr, "Mozilla/5.0 Applebot/0.1")
    assert res.verified is False
    assert res.fake_bot is True
    assert res.bot_name == "applebot"
    assert is_claimed_bot("curl/8.0") is None


class _FakeHttp:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get_json(self, url: str) -> object:
        self.calls.append(url)
        val = self.responses[url]
        if isinstance(val, Exception):
            raise val
        return val


def test_official_ip_list_verification_and_caching():
    now = [1000.0]
    http = _FakeHttp(
        {
            "https://example.com/openai.json": {"prefixes": [{"ipv4Prefix": "203.0.113.128/25"}]},
        }
    )
    verifier = BotVerifier(
        http_client=http,  # type: ignore[arg-type]
        list_urls=[("openai", "https://example.com/openai.json")],
        reverse_dns=lambda _ip: None,
        monotonic=lambda: now[0],
        load_lists=True,
    )
    addr = parse_ip("203.0.113.200")
    assert addr is not None
    res = verifier.check(addr, "GPTBot/1.0")
    assert res.verified is True
    assert res.bot_name == "openai"
    assert res.source == "ip_list"
    assert len(http.calls) == 1

    # Still cached
    verifier.check(addr, "GPTBot/1.0")
    assert len(http.calls) == 1


def test_detector_excludes_verified_bot_and_flags_fake_bot():
    verifier = BotVerifier(
        reverse_dns=lambda ip: (
            "crawl-1.googlebot.com" if ip == "198.51.100.1" else "host.example.com"
        ),
        forward_dns=lambda host: (
            ["198.51.100.1"] if host == "crawl-1.googlebot.com" else ["203.0.113.2"]
        ),
        load_lists=False,
    )
    records = [
        LogRecord(
            "198.51.100.1",
            BASE_TS + i,
            "GET",
            f"/shop/?filter_color=c{i}",
            200,
            "",
            "Googlebot/2.1",
        )
        for i in range(4)
    ] + [
        LogRecord(
            "203.0.113.2",
            BASE_TS + i,
            "GET",
            f"/shop/?filter_color=c{i}",
            200,
            "",
            "Googlebot/2.1",
        )
        for i in range(4)
    ]
    analysis = Detector(DetectorConfig()).analyze(
        records, Whitelist(), BASE_TS, BASE_TS + 60, bot_verifier=verifier
    )
    assert analysis.excluded == [("198.51.100.1", REASON_VERIFIED_BOT)]
    assert len(analysis.candidates) == 1
    assert analysis.candidates[0].ip == "203.0.113.2"
    assert analysis.candidates[0].fake_bot is True


def test_run_with_timeout_does_not_block_on_slow_dns():
    release = threading.Event()

    def slow_lookup() -> str:
        release.wait(5.0)
        return "late.googlebot.com"

    started = time.monotonic()
    try:
        result = _run_with_timeout(slow_lookup, timeout=0.05, default="fallback")
        elapsed = time.monotonic() - started
    finally:
        release.set()

    assert result == "fallback"
    assert elapsed < 0.5
