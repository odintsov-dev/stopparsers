"""Foreground CPU monitor. Only an incident opening triggers a log scan."""

import logging
import time
import zlib
from collections.abc import Callable
from pathlib import Path

from stopparsers.ai import AiCommenter
from stopparsers.asn import AsnDatabase, load_asn_database
from stopparsers.blocker.base import Blocker
from stopparsers.blocker.nftables import NftablesBlocker
from stopparsers.botverify import BotVerifier
from stopparsers.config import (
    DEFAULT_SECRETS_PATH,
    Config,
    ConfigError,
    Secrets,
    load_secrets,
)
from stopparsers.cpu import SAMPLE_SECONDS, CpuSample, CpuTracker, read_cpu
from stopparsers.detector import Analysis, Detector
from stopparsers.logformat import LogFormat, LogFormatError
from stopparsers.logreader import WindowReader, WindowReport
from stopparsers.procstat import ProcessSnapshot, group_usage, read_processes
from stopparsers.storage import Incident, Storage, open_storage
from stopparsers.telegram import (
    TelegramClient,
    TelegramError,
    TelegramHandler,
    format_incident_alert,
    generate_callback_token,
    proposal_keyboard,
)
from stopparsers.whitelist import Whitelist, local_addresses

logger = logging.getLogger(__name__)


class Monitor:
    def __init__(
        self,
        cfg: Config,
        storage: Storage,
        proc: Path,
        *,
        telegram_client: TelegramClient | None = None,
        telegram_handler: TelegramHandler | None = None,
        bot_verifier: BotVerifier | None = None,
        ai_commenter: AiCommenter | None = None,
        asn_db: AsnDatabase | None = None,
    ) -> None:
        self.cfg = cfg
        self.storage = storage
        self.proc = proc
        self.telegram_client = telegram_client
        self.telegram_handler = telegram_handler
        self.bot_verifier = (
            bot_verifier
            if bot_verifier is not None
            else (BotVerifier() if cfg.whitelist.verify_search_bots else None)
        )
        self.ai_commenter = ai_commenter
        self.asn_db = asn_db if asn_db is not None else load_asn_database(cfg.asn.db_path)
        self.tracker = storage.load_tracker(cfg.trigger)
        self.active = storage.active_incident()
        self.processes: ProcessSnapshot = {}
        self._last_sample: CpuSample | None = None
        self._last_groups: dict[str, float] = {}
        try:
            fmt = LogFormat(cfg.logs.format)
        except LogFormatError as exc:
            raise ConfigError(f"logs.format: {exc}") from exc
        self.reader = WindowReader(cfg.logs.access_log, fmt, cfg.logs.max_bytes_per_scan)
        self.detector = Detector(cfg.detector)

    def resume(self) -> None:
        if self.active and not self.storage.has_analysis(self.active.id):
            self._analyze(self.active)

    def poll_telegram(self, ts: int, *, poll_timeout: int = 0) -> None:
        if self.telegram_handler is None:
            return
        try:
            self.telegram_handler.expire_proposals(ts)
            self.telegram_handler.poll_once(ts, poll_timeout=poll_timeout)
        except TelegramError as exc:
            logger.warning("Telegram polling error: %s", exc)

    def tick(self, ts: int, monotonic: float) -> None:
        self.poll_telegram(ts, poll_timeout=0)
        try:
            current = read_cpu(self.proc, ts, monotonic)
        except (OSError, ValueError):
            logger.warning("Cannot read CPU counters, resetting streak")
            self.tracker = CpuTracker(self.cfg.trigger)
            self.processes = {}
            self.storage.record(self.tracker, None, {}, self.active, None)
            return

        try:
            processes = read_processes(self.proc)
        except OSError:
            logger.warning("Process statistics unavailable")
            processes = {}
        active = self.active
        sample, transition = self.tracker.observe(current, active=active is not None)
        groups = group_usage(self.processes, processes, sample.total_ticks) if sample else {}
        self.processes = processes
        self.active = self.storage.record(self.tracker, sample, groups, active, transition)
        if sample is None:
            return
        self._last_sample = sample
        self._last_groups = groups
        if active is None and self.active is not None:
            logger.info(
                "Incident %d opened start=%d end=%d busy=%.2f iowait=%.2f steal=%.2f groups=%s",
                self.active.id,
                self.active.started_at,
                ts,
                sample.busy,
                sample.iowait,
                sample.steal,
                groups,
            )
            self._analyze(self.active)
        elif active is not None and self.active is None:
            logger.info("Incident %d closed at=%d busy=%.2f", active.id, ts, sample.busy)
            self._notify_closed(active.id, ts, sample.busy)

    def _notify_closed(self, incident_id: int, ts: int, busy: float) -> None:
        if self.telegram_handler is not None:
            self.telegram_handler.close_incident_proposals(incident_id, ts)
        if self.telegram_client is None or self.telegram_handler is None:
            return
        chat_id = self.telegram_handler._chat_id
        msg = (
            f"[{self.cfg.site_name}] Incident #{incident_id} closed (CPU {busy:.1f}%)."
            if self.cfg.language == "en"
            else f"[{self.cfg.site_name}] Инцидент #{incident_id} закрыт (CPU {busy:.1f}%)."
        )
        try:
            self.telegram_client.send_message(chat_id, msg)
        except TelegramError as exc:
            logger.warning("Failed to send incident close alert: %s", exc)

    def _analyze(self, incident: Incident) -> None:
        start, end = incident.started_at, incident.opened_at
        report = WindowReport()
        analysis = Analysis(start, end)
        if end <= start:
            report.reasons.append("invalid_window")
        else:
            try:
                whitelist = Whitelist(self.cfg.whitelist.networks, local_addresses(self.proc))
                records = self.reader.read(start, end, report)
                verifier = self.bot_verifier if self.cfg.whitelist.verify_search_bots else None
                analysis = self.detector.analyze(
                    records, whitelist, start, end, bot_verifier=verifier
                )
            except (OSError, EOFError, zlib.error, ValueError, OverflowError):
                # Never log exception text or partially collected IPs from an unreadable window.
                report.reasons.append("read_error")
        self.storage.save_analysis(incident.id, analysis, report)
        logger.log(
            logging.INFO if report.complete else logging.WARNING,
            "Incident %d analysis complete=%s reasons=%s requests=%d filters=%d "
            "candidates=%d weak=%d excluded=%d",
            incident.id,
            report.complete,
            ",".join(report.reasons) or "-",
            analysis.requests,
            analysis.filter_requests,
            len(analysis.candidates),
            len(analysis.weak),
            len(analysis.excluded),
        )
        self._send_incident_alert(incident, analysis, report)

    def _send_incident_alert(
        self, incident: Incident, analysis: Analysis, report: WindowReport
    ) -> None:
        if self.telegram_client is None or self.telegram_handler is None:
            return
        now_ts = incident.opened_at
        already_banned = self.storage.active_ban_ips(now_ts)
        batch_ips = [c.ip for c in analysis.candidates if c.ip not in already_banned][
            : self.cfg.ban.max_per_batch
        ]
        expires_at = now_ts + self.cfg.telegram.decision_timeout_minutes * 60 if batch_ips else None
        sample = self._last_sample
        if sample is not None:
            busy, iowait, steal = sample.busy, sample.iowait, sample.steal
            groups = self._last_groups
        else:
            busy, iowait, steal, groups = self.storage.incident_context(incident.id)
        asn_summary = self.asn_db.summarize(batch_ips, limit=5) if self.asn_db and batch_ips else []
        ai_comment = (
            self.ai_commenter.comment(
                site_name=self.cfg.site_name,
                incident_id=incident.id,
                busy=busy,
                iowait=iowait,
                steal=steal,
                groups=groups,
                analysis=analysis,
                report=report,
                batch_ips=batch_ips,
                asn_summary=asn_summary,
                language=self.cfg.language,
            )
            if self.ai_commenter is not None and self.ai_commenter.enabled
            else None
        )
        text = format_incident_alert(
            cfg=self.cfg,
            incident=incident,
            busy=busy,
            iowait=iowait,
            steal=steal,
            groups=groups,
            analysis=analysis,
            report=report,
            batch_ips=batch_ips,
            expires_at=expires_at,
            asn_summary=asn_summary,
            ai_comment=ai_comment,
        )
        chat_id = self.telegram_handler._chat_id
        if not batch_ips or expires_at is None:
            try:
                self.telegram_client.send_message(chat_id, text)
            except TelegramError as exc:
                logger.warning("Failed to send diagnostic alert: %s", exc)
            return

        token = generate_callback_token()
        prop = self.storage.create_proposal(
            incident_id=incident.id,
            token=token,
            ips=batch_ips,
            chat_id=chat_id,
            message_id=None,
            created_at=now_ts,
            expires_at=expires_at,
        )
        markup = proposal_keyboard(token, len(batch_ips), self.cfg.language)
        try:
            msg_id = self.telegram_client.send_message(chat_id, text, reply_markup=markup)
            self.storage.set_proposal_message(prop.id, msg_id)
        except TelegramError as exc:
            logger.warning("Failed to send Telegram proposal: %s", exc)
            self.storage.mark_proposal_status(prop.id, "send_failed", now_ts)


def _build_services(
    cfg: Config,
    storage: Storage,
    proc: Path,
    secrets_path: Path | str | None,
    blocker: Blocker | None,
) -> tuple[TelegramClient | None, TelegramHandler | None, AiCommenter | None]:
    path = Path(secrets_path) if secrets_path is not None else DEFAULT_SECRETS_PATH
    if not path.exists():
        logger.warning("Secrets file %s not found; Telegram notifications disabled", path)
        ai_commenter = AiCommenter(cfg.ai) if cfg.ai.enabled else None
        return None, None, ai_commenter
    secrets_cfg: Secrets = load_secrets(path)
    ai_commenter = AiCommenter(cfg.ai, api_key=secrets_cfg.ai_api_key) if cfg.ai.enabled else None
    if (
        not secrets_cfg.telegram_bot_token
        or secrets_cfg.telegram_admin_user_id is None
        or secrets_cfg.telegram_chat_id is None
    ):
        logger.warning("Telegram secrets incomplete in %s; notifications disabled", path)
        return None, None, ai_commenter
    client = TelegramClient(cfg.telegram, secrets_cfg.telegram_bot_token)
    wl = Whitelist(cfg.whitelist.networks, local_addresses(proc))
    active_blocker = blocker or NftablesBlocker(ports=cfg.ban.ports)
    handler = TelegramHandler(
        cfg=cfg,
        secrets_cfg=secrets_cfg,
        storage=storage,
        client=client,
        blocker=active_blocker,
        whitelist=wl,
    )
    return client, handler, ai_commenter


def run(
    cfg: Config,
    *,
    wait: Callable[[float], bool],
    proc: Path = Path("/proc"),
    monotonic: Callable[[], float] = time.monotonic,
    now: Callable[[], float] = time.time,
    secrets_path: Path | str | None = None,
    blocker: Blocker | None = None,
) -> None:
    if not (proc / "stat").is_file():
        raise ConfigError("run requires Linux /proc/stat")
    if not cfg.storage.path.strip() or cfg.storage.path == ":memory:":
        raise ConfigError("storage.path: run requires a persistent SQLite file")
    with open_storage(cfg.storage) as storage:
        tg_client, tg_handler, ai_commenter = _build_services(
            cfg, storage, proc, secrets_path, blocker
        )
        monitor = Monitor(
            cfg,
            storage,
            proc,
            telegram_client=tg_client,
            telegram_handler=tg_handler,
            ai_commenter=ai_commenter,
        )
        monitor.resume()
        while True:
            started = monotonic()
            monitor.tick(int(now()), started)
            deadline = started + SAMPLE_SECONDS
            if tg_handler is None:
                delay = max(0.0, deadline - monotonic())
                if wait(delay):
                    return
            else:
                while True:
                    remaining = deadline - monotonic()
                    if remaining <= 0:
                        break
                    if wait(0.0):
                        return
                    poll_sec = min(20, max(1, int(remaining)))
                    monitor.poll_telegram(int(now()), poll_timeout=poll_sec)
                    if wait(0.0):
                        return
