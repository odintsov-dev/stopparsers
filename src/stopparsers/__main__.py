"""Command-line entry point: ``python -m stopparsers``."""

import argparse
import ipaddress
import json
import logging
import re
import signal
import sqlite3
import sys
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from stopparsers import __version__
from stopparsers.asn import load_asn_database
from stopparsers.blocker.base import Blocker, BlockerError
from stopparsers.blocker.nftables import NftablesBlocker
from stopparsers.botverify import BotVerifier
from stopparsers.check import run_checks
from stopparsers.config import DEFAULT_SECRETS_PATH, ConfigError, load_config, load_secrets
from stopparsers.daemon import run
from stopparsers.detector import Detector
from stopparsers.logformat import LogFormat, LogFormatError
from stopparsers.logreader import WindowReader, WindowReport
from stopparsers.report import render_text, to_json
from stopparsers.storage import open_storage
from stopparsers.telegram import TelegramClient, TelegramError
from stopparsers.whitelist import Whitelist, local_addresses

DEFAULT_CONFIG = "/etc/stopparsers/config.toml"
DEFAULT_SECRETS = str(DEFAULT_SECRETS_PATH)
EXIT_USAGE = 2
_DURATION_RE = re.compile(r"^(\d+)\s*([smhd])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: str) -> int:
    m = _DURATION_RE.match(value.strip().lower())
    if not m or int(m.group(1)) <= 0:
        raise argparse.ArgumentTypeError(f"invalid duration {value!r}, expected e.g. 15m, 2h, 90s")
    return int(m.group(1)) * _UNITS[m.group(2)]


def parse_local_time(value: str, tz: ZoneInfo) -> int:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            return int(datetime.strptime(value.strip(), fmt).replace(tzinfo=tz).timestamp())
        except ValueError:
            continue
    raise ValueError(f"invalid time {value!r}, expected 'YYYY-MM-DD HH:MM[:SS]'")


def _make_blocker(ports: Sequence[int]) -> Blocker:
    return NftablesBlocker(ports=ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stopparsers",
        description="Detect and ban IPs that enumerate WooCommerce catalog filters.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    monitor = sub.add_parser("run", help="monitor CPU and handle Telegram/nftables on Linux")
    monitor.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    monitor.add_argument("--secrets", default=DEFAULT_SECRETS, help=f"default: {DEFAULT_SECRETS}")

    an = sub.add_parser("analyze", help="analyze access.log for a time window (never bans)")
    an.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    an.add_argument("--log", help="access log path (overrides logs.access_log)")
    an.add_argument("--format", help="preset name or log_format string (overrides logs.format)")
    window = an.add_mutually_exclusive_group(required=True)
    window.add_argument("--last", type=parse_duration, help="window ending now, e.g. 15m, 2h")
    window.add_argument("--from", dest="start", help="window start, 'YYYY-MM-DD HH:MM' (site tz)")
    an.add_argument("--to", dest="end", help="window end for --from (default: now)")
    an.add_argument("--json", action="store_true", help="machine-readable output")
    an.add_argument("--limit", type=int, default=30, help="rows to show per table (default 30)")
    an.add_argument("--show-weak", action="store_true", help="also list weak matches")
    an.add_argument("--asn-db", help="offline ASN database path (overrides asn.db_path)")

    st = sub.add_parser("status", help="show current incident, bans, and pending proposals")
    st.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")

    chk = sub.add_parser("check", help="verify config, secrets, logs, proxy setup, nft, Telegram")
    chk.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    chk.add_argument("--secrets", default=DEFAULT_SECRETS, help=f"default: {DEFAULT_SECRETS}")
    chk.add_argument("--skip-network", action="store_true", help="skip Telegram getMe check")

    ta = sub.add_parser("test-alert", help="send a test Telegram alert (never bans)")
    ta.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    ta.add_argument("--secrets", default=DEFAULT_SECRETS, help=f"default: {DEFAULT_SECRETS}")

    bans_cmd = sub.add_parser("bans", help="list active bans")
    bans_cmd.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    bans_cmd.add_argument("--json", action="store_true", help="machine-readable output")

    unban_cmd = sub.add_parser("unban", help="remove one IP from active bans")
    unban_cmd.add_argument("ip", help="IPv4 or IPv6 address to unban")
    unban_cmd.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")

    ub_cmd = sub.add_parser("unban-batch", help="remove all IPs from a ban batch")
    ub_cmd.add_argument("batch_id", type=int, help="batch ID to unban")
    ub_cmd.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")

    fl_cmd = sub.add_parser("flush", help="clear all active bans from nftables and state")
    fl_cmd.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")

    rs_cmd = sub.add_parser("restore", help="restore active bans into nftables after reboot")
    rs_cmd.add_argument("--config", default=DEFAULT_CONFIG, help=f"default: {DEFAULT_CONFIG}")
    return parser


def cmd_analyze(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    tz = cfg.tz
    try:
        fmt = LogFormat(args.format or cfg.logs.format)
    except LogFormatError as exc:
        raise ConfigError(f"logs.format: {exc}") from exc

    now = int(time.time())
    if args.last is not None:
        if args.end:
            raise ConfigError("--to can only be used with --from")
        start, end = now - args.last, now
    else:
        try:
            start = parse_local_time(args.start, tz)
            end = parse_local_time(args.end, tz) if args.end else now
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    if end <= start:
        raise ConfigError("window end must be after its start")

    reader = WindowReader(args.log or cfg.logs.access_log, fmt, cfg.logs.max_bytes_per_scan)
    report = WindowReport()
    whitelist = Whitelist(cfg.whitelist.networks, local_addresses())
    verifier = BotVerifier() if cfg.whitelist.verify_search_bots else None
    analysis = Detector(cfg.detector).analyze(
        reader.read(start, end, report), whitelist, start, end, bot_verifier=verifier
    )

    asn_db = load_asn_database(args.asn_db if args.asn_db is not None else cfg.asn.db_path)
    if args.json:
        print(json.dumps(to_json(analysis, report, asn_db=asn_db), ensure_ascii=False, indent=2))
    else:
        print(
            render_text(
                analysis,
                report,
                site=cfg.site_name,
                tz=tz,
                language=cfg.language,
                show=max(args.limit, 0),
                show_weak=args.show_weak,
                asn_db=asn_db,
            )
        )
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    stop = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        run(cfg, wait=stop.wait, secrets_path=args.secrets)
    except KeyboardInterrupt:
        pass
    except (OSError, sqlite3.Error) as exc:
        logging.error("Cannot access monitoring state (%s)", type(exc).__name__)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    items = run_checks(
        args.config,
        args.secrets,
        skip_network=args.skip_network,
    )
    has_fail = False
    for item in items:
        tag = item.status.upper()
        print(f"[{tag:<4}] {item.name}: {item.detail}")
        if item.status == "fail":
            has_fail = True
    return 1 if has_fail else 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    now = int(time.time())
    with open_storage(cfg.storage) as storage:
        active = storage.active_incident()
        bans = storage.active_bans(now)
        pending = storage.pending_proposals()
    print(f"site: {cfg.site_name}")
    print(f"active_incident: {active.id if active else 'none'}")
    print(f"active_bans: {len(bans)}")
    print(f"pending_proposals: {len(pending)}")
    return 0


def cmd_test_alert(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    sec = load_secrets(args.secrets)
    if not sec.telegram_bot_token or sec.telegram_chat_id is None:
        raise ConfigError("secrets.env must define TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
    client = TelegramClient(cfg.telegram, sec.telegram_bot_token)
    msg = (
        f"[{cfg.site_name}] Test alert OK (no ban)."
        if cfg.language == "en"
        else f"[{cfg.site_name}] Тестовое уведомление OK (без бана)."
    )
    try:
        msg_id = client.send_message(sec.telegram_chat_id, msg)
    except TelegramError as exc:
        print(f"stopparsers: error: {exc}", file=sys.stderr)
        return 1
    print(f"Test alert sent (message_id={msg_id})")
    return 0


def cmd_bans(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    now = int(time.time())
    with open_storage(cfg.storage) as storage:
        bans = storage.active_bans(now)
    if args.json:
        payload = [
            {
                "ip": b.ip,
                "batch_id": b.batch_id,
                "applied_at": b.applied_at,
                "expires_at": b.expires_at,
                "ttl_seconds": max(0, b.expires_at - now),
            }
            for b in bans
        ]
        print(json.dumps(payload, indent=2))
        return 0
    if not bans:
        print("No active bans.")
        return 0
    tz = cfg.tz
    for b in bans:
        exp = datetime.fromtimestamp(b.expires_at, tz=UTC).astimezone(tz).strftime("%Y-%m-%d %H:%M")
        print(f"{b.ip}\tbatch={b.batch_id}\texpires={exp}")
    return 0


def cmd_unban(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    try:
        norm = str(ipaddress.ip_address(args.ip.strip()))
    except ValueError as exc:
        raise ConfigError(f"invalid IP address {args.ip!r}") from exc
    now = int(time.time())
    blocker = _make_blocker(cfg.ban.ports)
    try:
        blocker.remove([norm])
    except BlockerError as exc:
        print(f"stopparsers: error: {exc}", file=sys.stderr)
        return 1
    with open_storage(cfg.storage) as storage:
        count = storage.mark_bans_removed([norm], now, "cli_unban")
        storage.add_audit(now, "unban", "cli", {"ip": norm, "count": count})
    print(f"Unbanned {norm} ({count} record(s))")
    return 0


def cmd_unban_batch(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    now = int(time.time())
    blocker = _make_blocker(cfg.ban.ports)
    with open_storage(cfg.storage) as storage:
        ips = storage.batch_active_ips(args.batch_id)
        if ips:
            try:
                blocker.remove(ips)
            except BlockerError as exc:
                print(f"stopparsers: error: {exc}", file=sys.stderr)
                return 1
            storage.mark_batch_removed(args.batch_id, now, "cli_unban_batch")
        storage.add_audit(now, "unban_batch", "cli", {"batch_id": args.batch_id, "count": len(ips)})
    print(f"Unbanned batch #{args.batch_id} ({len(ips)} IP(s))")
    return 0


def cmd_flush(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    now = int(time.time())
    blocker = _make_blocker(cfg.ban.ports)
    try:
        blocker.flush()
    except BlockerError as exc:
        print(f"stopparsers: error: {exc}", file=sys.stderr)
        return 1
    with open_storage(cfg.storage) as storage:
        count = storage.mark_all_bans_removed(now, "cli_flush")
        storage.add_audit(now, "flush", "cli", {"count": count})
    print(f"Flushed all bans ({count} record(s))")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    now = int(time.time())
    blocker = _make_blocker(cfg.ban.ports)
    with open_storage(cfg.storage) as storage:
        bans = storage.active_bans(now)
    to_apply = [(b.ip, b.expires_at - now) for b in bans if b.expires_at > now]
    try:
        blocker.ensure()
        if to_apply:
            blocker.apply(to_apply)
    except BlockerError as exc:
        print(f"stopparsers: error: {exc}", file=sys.stderr)
        return 1
    print(f"Restored {len(to_apply)} active ban(s)")
    return 0


_COMMANDS = {
    "analyze": cmd_analyze,
    "check": cmd_check,
    "run": cmd_run,
    "status": cmd_status,
    "test-alert": cmd_test_alert,
    "bans": cmd_bans,
    "unban": cmd_unban,
    "unban-batch": cmd_unban_batch,
    "flush": cmd_flush,
    "restore": cmd_restore,
}


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    try:
        handler = _COMMANDS.get(args.command)
        if handler is not None:
            return handler(args)
    except ConfigError as exc:
        print(f"stopparsers: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
