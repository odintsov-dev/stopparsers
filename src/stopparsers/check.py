"""Environment, configuration, log format, and proxy/Cloudflare diagnostics."""

import ipaddress
import os
import shutil
import sqlite3
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from stopparsers.asn import AsnDatabase, AsnError
from stopparsers.config import Config, ConfigError, Secrets, load_config, load_secrets
from stopparsers.logformat import LogFormat, LogFormatError
from stopparsers.storage import open_storage
from stopparsers.telegram import TelegramClient, TelegramError
from stopparsers.whitelist import IPNetwork, local_addresses, parse_ip

CheckStatus = Literal["ok", "warn", "fail"]

# Published Cloudflare IPv4/IPv6 ranges (https://www.cloudflare.com/ips/).
_CLOUDFLARE_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

_LOCAL_PROXY_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)

_TAIL_BYTES = 65536
_SAMPLE_LINES = 500


@dataclass(frozen=True, slots=True)
class CheckItem:
    name: str
    status: CheckStatus
    detail: str


def is_cloudflare_ip(raw_ip: str) -> bool:
    addr = parse_ip(raw_ip)
    return addr is not None and any(addr in net for net in _CLOUDFLARE_NETWORKS)


def is_local_proxy_ip(raw_ip: str, server_addrs: frozenset[object] = frozenset()) -> bool:
    addr = parse_ip(raw_ip)
    if addr is None:
        return False
    if addr in server_addrs:
        return True
    return any(addr in net for net in _LOCAL_PROXY_NETWORKS)


def _read_tail_lines(
    path: Path, max_bytes: int = _TAIL_BYTES, limit: int = _SAMPLE_LINES
) -> list[str]:
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - max_bytes)
        fh.seek(start)
        if start > 0:
            fh.readline()
        lines: list[str] = []
        for raw in fh:
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if text:
                lines.append(text)
    return lines[-limit:]


def run_checks(
    config_path: str | Path,
    secrets_path: str | Path,
    *,
    skip_network: bool = False,
    proc: Path = Path("/proc"),
    which: Callable[[str], str | None] = shutil.which,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    telegram_factory: Callable[[Config, Secrets], TelegramClient] | None = None,
) -> list[CheckItem]:
    items: list[CheckItem] = []

    cfg: Config | None = None
    try:
        cfg = load_config(config_path)
        items.append(CheckItem("config", "ok", f"{config_path} (site={cfg.site_name})"))
    except ConfigError as exc:
        items.append(CheckItem("config", "fail", str(exc)))
        return items

    fmt: LogFormat | None = None
    try:
        fmt = LogFormat(cfg.logs.format)
        items.append(CheckItem("log_format", "ok", f"valid ({len(fmt.fields)} fields)"))
    except LogFormatError as exc:
        items.append(CheckItem("log_format", "fail", str(exc)))

    sec: Secrets | None = None
    sec_path = Path(secrets_path)
    if not sec_path.exists():
        items.append(CheckItem("secrets", "fail", f"{sec_path} not found"))
    else:
        try:
            sec = load_secrets(sec_path)
            missing: list[str] = []
            if not sec.telegram_bot_token:
                missing.append("TELEGRAM_BOT_TOKEN")
            if sec.telegram_admin_user_id is None:
                missing.append("TELEGRAM_ADMIN_USER_ID")
            if sec.telegram_chat_id is None:
                missing.append("TELEGRAM_CHAT_ID")
            if cfg.ai.enabled and not sec.ai_api_key:
                missing.append("AI_API_KEY")
            if missing:
                items.append(CheckItem("secrets", "warn", f"missing: {', '.join(missing)}"))
            else:
                items.append(CheckItem("secrets", "ok", f"{sec_path} loaded"))
        except ConfigError as exc:
            items.append(CheckItem("secrets", "fail", str(exc)))

    try:
        with open_storage(cfg.storage):
            pass
        items.append(CheckItem("storage", "ok", cfg.storage.path))
    except (OSError, sqlite3.Error, ConfigError) as exc:
        items.append(CheckItem("storage", "fail", f"{cfg.storage.path}: {type(exc).__name__}"))

    log_path = Path(cfg.logs.access_log)
    if not log_path.is_file():
        items.append(CheckItem("access_log", "fail", f"{log_path} not found"))
    elif fmt is None:
        items.append(CheckItem("access_log", "warn", "skipped (invalid log_format)"))
    else:
        try:
            lines = _read_tail_lines(log_path)
            parsed_ips: list[str] = []
            for line in lines:
                rec = fmt.parse(line)
                if rec is not None:
                    parsed_ips.append(rec.ip)
            if not lines:
                items.append(CheckItem("access_log", "warn", f"{log_path} is empty"))
            elif not parsed_ips:
                items.append(
                    CheckItem(
                        "access_log",
                        "fail",
                        f"0/{len(lines)} sampled lines matched logs.format",
                    )
                )
            else:
                items.append(
                    CheckItem(
                        "access_log",
                        "ok",
                        f"{len(parsed_ips)}/{len(lines)} sampled lines parsed",
                    )
                )
                server_addrs = frozenset(local_addresses(proc))
                cf_count = sum(1 for ip in parsed_ips if is_cloudflare_ip(ip))
                local_count = sum(1 for ip in parsed_ips if is_local_proxy_ip(ip, server_addrs))
                proxy_count = cf_count + local_count
                total = len(parsed_ips)
                if proxy_count * 2 >= total:
                    kind = "Cloudflare" if cf_count >= local_count else "local/reverse proxy"
                    items.append(
                        CheckItem(
                            "proxy_check",
                            "fail",
                            f"{kind} IPs detected ({proxy_count}/{total} requests); "
                            "nftables bans are disabled behind a proxy because banning would "
                            "block the proxy instead of clients",
                        )
                    )
                else:
                    items.append(
                        CheckItem(
                            "proxy_check",
                            "ok",
                            f"direct client IPs ({total - proxy_count}/{total} non-proxy)",
                        )
                    )
        except OSError as exc:
            items.append(CheckItem("access_log", "fail", f"{log_path}: {exc}"))

    nft_bin = which("nft")
    if not nft_bin:
        items.append(CheckItem("nftables", "fail", "nft binary not found in PATH"))
    else:
        try:
            res = run_cmd(
                [nft_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                shell=False,
            )
            if res.returncode == 0:
                items.append(CheckItem("nftables", "ok", res.stdout.strip() or nft_bin))
            else:
                items.append(CheckItem("nftables", "warn", f"nft exited with {res.returncode}"))
        except (OSError, subprocess.SubprocessError) as exc:
            items.append(CheckItem("nftables", "warn", str(exc)))

    if cfg.asn.db_path.strip():
        try:
            asn_db = AsnDatabase.load(cfg.asn.db_path)
            items.append(CheckItem("asn_db", "ok", f"{cfg.asn.db_path} ({len(asn_db)} ranges)"))
        except AsnError as exc:
            items.append(CheckItem("asn_db", "warn", str(exc)))

    if skip_network:
        items.append(CheckItem("telegram", "warn", "skipped (--skip-network)"))
    elif sec is not None and sec.telegram_bot_token:
        try:
            client = (
                telegram_factory(cfg, sec)
                if telegram_factory is not None
                else TelegramClient(cfg.telegram, sec.telegram_bot_token)
            )
            me = client.get_me()
            username = me.get("username", "unknown")
            items.append(CheckItem("telegram", "ok", f"connected as @{username}"))
        except TelegramError as exc:
            items.append(CheckItem("telegram", "fail", str(exc)))
    else:
        items.append(CheckItem("telegram", "warn", "skipped (TELEGRAM_BOT_TOKEN not set)"))

    return items
