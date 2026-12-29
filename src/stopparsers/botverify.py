"""Verification of search engine and AI crawlers (rDNS + forward DNS and official IP lists)."""

import ipaddress
import logging
import socket
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Any

from stopparsers.http import HttpClient, HttpError
from stopparsers.whitelist import IPAddress, IPNetwork, parse_ip

logger = logging.getLogger(__name__)

REASON_VERIFIED_BOT = "verified_bot"
BOT_CACHE_TTL_SECONDS = 86400.0
DNS_TIMEOUT_SECONDS = 2.0

_DNS_BOT_SUFFIXES: dict[str, tuple[str, ...]] = {
    "googlebot": (".googlebot.com", ".google.com"),
    "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"),
    "bingbot": (".search.msn.com",),
    "applebot": (".applebot.apple.com",),
}

_OFFICIAL_IP_LIST_URLS: tuple[tuple[str, str], ...] = (
    ("openai", "https://openai.com/searchbot.json"),
    ("openai", "https://openai.com/gptbot.json"),
    ("openai", "https://openai.com/chatgpt-user.json"),
    ("duckduckgo", "https://duckduckgo.com/duckduckgobot.json"),
)

_CLAIMED_BOT_MARKERS: tuple[tuple[str, str], ...] = (
    ("googlebot", "googlebot"),
    ("yandexbot", "yandexbot"),
    ("yandex.com/bots", "yandexbot"),
    ("bingbot", "bingbot"),
    ("applebot", "applebot"),
    ("duckduckbot", "duckduckgo"),
    ("gptbot", "openai"),
    ("oai-searchbot", "openai"),
    ("chatgpt-user", "openai"),
)


@dataclass(frozen=True, slots=True)
class BotCheckResult:
    verified: bool
    bot_name: str | None = None
    fake_bot: bool = False
    source: str = ""


def is_claimed_bot(user_agent: str) -> str | None:
    """Return claimed bot family if User-Agent pretends to be a known crawler."""
    ua = user_agent.lower()
    for marker, bot_name in _CLAIMED_BOT_MARKERS:
        if marker in ua:
            return bot_name
    return None


def parse_ip_prefixes(payload: Any) -> list[IPNetwork]:
    """Extract IPv4/IPv6 CIDR networks from official crawler JSON payloads."""
    if not isinstance(payload, dict):
        return []
    networks: list[IPNetwork] = []
    prefixes = payload.get("prefixes")
    if isinstance(prefixes, list):
        for item in prefixes:
            if isinstance(item, str):
                _append_network(networks, item)
            elif isinstance(item, dict):
                for key in ("ipv4Prefix", "ipv6Prefix", "ip_prefix"):
                    raw = item.get(key)
                    if isinstance(raw, str):
                        _append_network(networks, raw)
    return networks


def _append_network(target: list[IPNetwork], raw: str) -> None:
    try:
        target.append(ipaddress.ip_network(raw.strip(), strict=False))
    except ValueError:
        return


def _match_dns_bot(hostname: str) -> str | None:
    host = hostname.strip().rstrip(".").lower()
    if not host:
        return None
    for bot_name, suffixes in _DNS_BOT_SUFFIXES.items():
        if any(host.endswith(suffix) for suffix in suffixes):
            return bot_name
    return None


def _default_reverse_dns(ip_str: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
    except OSError:
        return None
    return host


def _default_forward_dns(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except OSError:
        return []
    return [str(info[4][0]) for info in infos if info[4]]


def _run_with_timeout[T](fn: Callable[[], T], timeout: float, default: T) -> T:
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(fn)
    try:
        return future.result(timeout=timeout)
    except (FuturesTimeoutError, OSError):
        return default
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class BotVerifier:
    """Verifies known crawlers via official IP lists and reverse+forward DNS."""

    def __init__(
        self,
        *,
        http_client: HttpClient | None = None,
        list_urls: Sequence[tuple[str, str]] = _OFFICIAL_IP_LIST_URLS,
        reverse_dns: Callable[[str], str | None] | None = None,
        forward_dns: Callable[[str], Sequence[str]] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        cache_ttl: float = BOT_CACHE_TTL_SECONDS,
        dns_timeout: float = DNS_TIMEOUT_SECONDS,
        load_lists: bool = True,
    ) -> None:
        self._http = http_client
        self._list_urls = tuple(list_urls)
        self._reverse_dns = reverse_dns
        self._forward_dns = forward_dns
        self._monotonic = monotonic
        self._cache_ttl = cache_ttl
        self._dns_timeout = dns_timeout
        self._load_lists = load_lists

        self._lists_loaded_at: float | None = None
        self._ip_lists: list[tuple[str, tuple[IPNetwork, ...]]] = []
        self._dns_cache: dict[str, tuple[bool, str | None, float]] = {}

    def _refresh_lists_if_needed(self) -> None:
        if not self._load_lists or not self._list_urls:
            return
        now = self._monotonic()
        if self._lists_loaded_at is not None and now - self._lists_loaded_at < self._cache_ttl:
            return
        client = self._http or HttpClient(timeout=10.0)
        loaded: list[tuple[str, tuple[IPNetwork, ...]]] = []
        for bot_name, url in self._list_urls:
            try:
                payload = client.get_json(url)
            except HttpError as exc:
                logger.warning("Failed to fetch bot IP list %s: %s", url, exc)
                continue
            nets = tuple(parse_ip_prefixes(payload))
            if nets:
                loaded.append((bot_name, nets))
        if loaded or self._lists_loaded_at is None:
            self._ip_lists = loaded
        self._lists_loaded_at = now

    def _lookup_reverse(self, ip_str: str) -> str | None:
        if self._reverse_dns is not None:
            return self._reverse_dns(ip_str)
        return _run_with_timeout(lambda: _default_reverse_dns(ip_str), self._dns_timeout, None)

    def _lookup_forward(self, hostname: str) -> Sequence[str]:
        if self._forward_dns is not None:
            return self._forward_dns(hostname)
        return _run_with_timeout(lambda: _default_forward_dns(hostname), self._dns_timeout, ())

    def verify_ip(self, addr: IPAddress) -> tuple[bool, str | None, str]:
        """Verify whether ``addr`` belongs to a known search/AI crawler."""
        self._refresh_lists_if_needed()
        for bot_name, nets in self._ip_lists:
            if any(addr in net for net in nets):
                return True, bot_name, "ip_list"

        key = str(addr)
        now = self._monotonic()
        cached = self._dns_cache.get(key)
        if cached is not None and now < cached[2]:
            return cached[0], cached[1], "rdns" if cached[0] else ""

        hostname = self._lookup_reverse(key)
        bot_name = _match_dns_bot(hostname) if hostname else None
        verified = False
        if hostname and bot_name:
            resolved = self._lookup_forward(hostname.strip().rstrip("."))
            for raw in resolved:
                parsed = parse_ip(raw)
                if parsed == addr:
                    verified = True
                    break

        self._dns_cache[key] = (verified, bot_name if verified else None, now + self._cache_ttl)
        return verified, (bot_name if verified else None), ("rdns" if verified else "")

    def check(self, addr: IPAddress, user_agent: str = "") -> BotCheckResult:
        """Verify IP and detect spoofed crawler User-Agents."""
        verified, bot_name, source = self.verify_ip(addr)
        if verified:
            return BotCheckResult(verified=True, bot_name=bot_name, fake_bot=False, source=source)
        claimed = is_claimed_bot(user_agent)
        return BotCheckResult(
            verified=False,
            bot_name=claimed,
            fake_bot=claimed is not None,
            source="",
        )
