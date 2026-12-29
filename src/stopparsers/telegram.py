"""Telegram Bot API client, message formatting, and secure callback/command handling."""

import ipaddress
import logging
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from stopparsers.asn import AsnInfo
from stopparsers.blocker.base import Blocker, BlockerError
from stopparsers.config import Config, Secrets, TelegramConfig
from stopparsers.detector import Analysis
from stopparsers.http import HttpClient, HttpError, mask_secrets
from stopparsers.logreader import WindowReport
from stopparsers.storage import Incident, Proposal, Storage, compute_ips_hash
from stopparsers.whitelist import Whitelist, parse_ip

logger = logging.getLogger(__name__)


class TelegramError(Exception):
    """Telegram Bot API error with redacted secrets."""


def generate_callback_token() -> str:
    """Return a short random URL-safe token for Telegram callback_data."""
    return secrets.token_urlsafe(12)


def _fmt_ts(ts: int, tz: ZoneInfo) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")


def _fmt_duration(seconds: int, lang: str) -> str:
    if seconds <= 0:
        return "0m" if lang == "en" else "0м"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    parts: list[str] = []
    if days:
        parts.append(f"{days}d" if lang == "en" else f"{days}д")
    if hours:
        parts.append(f"{hours}h" if lang == "en" else f"{hours}ч")
    if mins or not parts:
        parts.append(f"{mins}m" if lang == "en" else f"{mins}м")
    return " ".join(parts)


def format_incident_alert(
    *,
    cfg: Config,
    incident: Incident,
    busy: float,
    iowait: float,
    steal: float,
    groups: dict[str, float],
    analysis: Analysis,
    report: WindowReport,
    batch_ips: Sequence[str],
    expires_at: int | None,
    asn_summary: Sequence[tuple[AsnInfo, int]] = (),
    ai_comment: str | None = None,
) -> str:
    tz = cfg.tz
    lang = cfg.language
    top_groups = ", ".join(
        f"{name} {pct:.0f}%"
        for name, pct in sorted(groups.items(), key=lambda kv: kv[1], reverse=True)[:4]
        if pct >= 1.0
    )
    excluded = analysis.excluded_counts()
    excl_str = ", ".join(f"{k}: {v}" for k, v in sorted(excluded.items())) or "-"
    start_s = _fmt_ts(incident.started_at, tz)
    end_s = _fmt_ts(incident.opened_at, tz)

    if lang == "en":
        lines = [
            f"[{cfg.site_name}] CPU spike incident #{incident.id}",
            f"Window: {start_s} -> {end_s}",
            f"CPU: busy {busy:.1f}% (iowait {iowait:.1f}%, steal {steal:.1f}%)",
            f"Processes: {top_groups or '-'}",
            f"Log: {analysis.requests} req, {analysis.filter_requests} filter req"
            + ("" if report.complete else f" (INCOMPLETE: {', '.join(report.reasons)})"),
            f"Candidates: {len(batch_ips)} (weak: {len(analysis.weak)}, excluded: {excl_str})",
        ]
        if asn_summary:
            asn_line = ", ".join(f"{info.format()} ({cnt})" for info, cnt in asn_summary)
            lines.append(f"ASN: {asn_line}")
        if ai_comment:
            lines.append(f"AI: {ai_comment}")
        if batch_ips and expires_at is not None:
            lines.append(
                f"Ban {len(batch_ips)} IP(s) for {cfg.ban.duration_days}d? "
                f"Decision expires at {_fmt_ts(expires_at, tz)}."
            )
        else:
            lines.append("Diagnostic only: no ban candidates found.")
        return "\n".join(lines)

    lines = [
        f"[{cfg.site_name}] Инцидент #{incident.id}: всплеск CPU",
        f"Окно: {start_s} -> {end_s}",
        f"CPU: {busy:.1f}% (iowait {iowait:.1f}%, steal {steal:.1f}%)",
        f"Процессы: {top_groups or '-'}",
        f"Лог: {analysis.requests} запр., {analysis.filter_requests} к фильтрам"
        + ("" if report.complete else f" (НЕПОЛНОЕ ОКНО: {', '.join(report.reasons)})"),
        f"Кандидаты: {len(batch_ips)} (одиночные: {len(analysis.weak)}, исключены: {excl_str})",
    ]
    if asn_summary:
        asn_line = ", ".join(f"{info.format()} ({cnt})" for info, cnt in asn_summary)
        lines.append(f"ASN: {asn_line}")
    if ai_comment:
        lines.append(f"Комментарий AI: {ai_comment}")
    if batch_ips and expires_at is not None:
        lines.append(
            f"Забанить {len(batch_ips)} IP на {cfg.ban.duration_days} дн.? "
            f"Решение действует до {_fmt_ts(expires_at, tz)}."
        )
    else:
        lines.append("Диагностика: кандидатов на бан нет.")
    return "\n".join(lines)


def proposal_keyboard(token: str, count: int, lang: str) -> dict[str, Any]:
    yes_label = f"Yes, {count}" if lang == "en" else f"Да, {count}"
    no_label = "No" if lang == "en" else "Нет"
    show_label = "Show IP" if lang == "en" else "Показать IP"
    return {
        "inline_keyboard": [
            [
                {"text": yes_label, "callback_data": f"y:{token}"},
                {"text": no_label, "callback_data": f"n:{token}"},
            ],
            [{"text": show_label, "callback_data": f"s:{token}:0"}],
        ]
    }


def ip_page_message(
    ips: Sequence[str], token: str, page: int, page_size: int, lang: str
) -> tuple[str, dict[str, Any] | None]:
    total = len(ips)
    max_page = max(0, (total - 1) // page_size)
    page = max(0, min(page, max_page))
    start = page * page_size
    chunk = ips[start : start + page_size]
    header = (
        f"IPs {start + 1}-{start + len(chunk)} of {total}:"
        if lang == "en"
        else f"IP {start + 1}-{start + len(chunk)} из {total}:"
    )
    text = header + "\n" + "\n".join(chunk)
    nav: list[dict[str, str]] = []
    if page > 0:
        nav.append(
            {"text": "Prev" if lang == "en" else "Назад", "callback_data": f"s:{token}:{page - 1}"}
        )
    if page < max_page:
        nav.append(
            {"text": "Next" if lang == "en" else "Далее", "callback_data": f"s:{token}:{page + 1}"}
        )
    markup = {"inline_keyboard": [nav]} if nav else None
    return text, markup


class TelegramClient:
    """Telegram Bot API client using stopparsers.http.HttpClient."""

    def __init__(
        self,
        cfg: TelegramConfig,
        bot_token: str,
        http: HttpClient | None = None,
    ) -> None:
        if not bot_token:
            raise TelegramError("TELEGRAM_BOT_TOKEN is required")
        self._cfg = cfg
        self._token = bot_token
        self._http = http or HttpClient(
            timeout=float(cfg.timeout_seconds),
            http_proxy=cfg.http_proxy,
            verify_tls=cfg.verify_tls,
            secrets=(bot_token,),
        )

    def _url(self, method: str) -> str:
        return self._cfg.url_template.format(
            base=self._cfg.api_base_url.rstrip("/"),
            token=self._token,
            method=method,
        )

    def _call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        try:
            if payload is None:
                data = self._http.get_json(self._url(method), timeout=timeout)
            else:
                data = self._http.post_json(self._url(method), payload, timeout=timeout)
        except HttpError as exc:
            raise TelegramError(mask_secrets(str(exc), (self._token,))) from None
        if not isinstance(data, dict) or not data.get("ok"):
            desc = (
                data.get("description", "unknown error") if isinstance(data, dict) else "bad JSON"
            )
            raise TelegramError(
                mask_secrets(f"Telegram API error ({method}): {desc}", (self._token,))
            )
        return data.get("result")

    def get_me(self) -> dict[str, Any]:
        res = self._call("getMe")
        return res if isinstance(res, dict) else {}

    def get_updates(
        self, *, offset: int | None = None, poll_timeout: int = 20
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "timeout": poll_timeout,
            "allowed_updates": ["message", "callback_query"],
        }
        if offset is not None:
            payload["offset"] = offset
        http_timeout = max(float(self._cfg.timeout_seconds), float(poll_timeout) + 5.0)
        res = self._call("getUpdates", payload, timeout=http_timeout)
        return res if isinstance(res, list) else []

    def send_message(
        self, chat_id: int, text: str, reply_markup: dict[str, Any] | None = None
    ) -> int:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        res = self._call("sendMessage", payload)
        if not isinstance(res, dict) or not isinstance(res.get("message_id"), int):
            raise TelegramError("sendMessage returned no message_id")
        return int(res["message_id"])

    def edit_message_reply_markup(
        self, chat_id: int, message_id: int, reply_markup: dict[str, Any] | None = None
    ) -> None:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": message_id,
            "reply_markup": reply_markup if reply_markup is not None else {"inline_keyboard": []},
        }
        self._call("editMessageReplyMarkup", payload)

    def answer_callback_query(
        self, callback_query_id: str, text: str = "", show_alert: bool = False
    ) -> None:
        payload: dict[str, Any] = {"callback_query_id": callback_query_id}
        if text:
            payload["text"] = text
        if show_alert:
            payload["show_alert"] = True
        self._call("answerCallbackQuery", payload)


class TelegramHandler:
    """Processes Telegram updates (callbacks and admin commands) securely."""

    def __init__(
        self,
        *,
        cfg: Config,
        secrets_cfg: Secrets,
        storage: Storage,
        client: TelegramClient,
        blocker: Blocker,
        whitelist: Whitelist,
    ) -> None:
        if secrets_cfg.telegram_admin_user_id is None or secrets_cfg.telegram_chat_id is None:
            raise TelegramError("TELEGRAM_ADMIN_USER_ID and TELEGRAM_CHAT_ID are required")
        self._cfg = cfg
        self._admin_id = secrets_cfg.telegram_admin_user_id
        self._chat_id = secrets_cfg.telegram_chat_id
        self._storage = storage
        self._client = client
        self._blocker = blocker
        self._whitelist = whitelist

    def poll_once(self, now: int, *, poll_timeout: int = 0) -> None:
        last_id = self._storage.last_tg_update_id()
        offset = last_id + 1 if last_id is not None else None
        updates = self._client.get_updates(offset=offset, poll_timeout=poll_timeout)
        for upd in updates:
            if not isinstance(upd, dict) or not isinstance(upd.get("update_id"), int):
                continue
            update_id = upd["update_id"]
            if self._storage.is_tg_update_processed(update_id):
                continue
            self._storage.record_tg_update(update_id, now)
            if "callback_query" in upd and isinstance(upd["callback_query"], dict):
                self._handle_callback(upd["callback_query"], update_id, now)
            elif "message" in upd and isinstance(upd["message"], dict):
                self._handle_message(upd["message"], now)

    def expire_proposals(self, now: int) -> None:
        for prop in self._storage.pending_proposals():
            if now > prop.expires_at and self._storage.mark_proposal_status(
                prop.id, "expired", now
            ):
                self._clear_markup_safe(prop)

    def close_incident_proposals(self, incident_id: int, now: int) -> None:
        for prop in self._storage.pending_proposals(incident_id):
            if self._storage.mark_proposal_status(prop.id, "closed", now):
                self._clear_markup_safe(prop)

    def _clear_markup_safe(self, prop: Proposal) -> None:
        if prop.message_id is None:
            return
        try:
            self._client.edit_message_reply_markup(prop.chat_id, prop.message_id)
        except TelegramError as exc:
            logger.warning("Failed to clear Telegram buttons for proposal %d: %s", prop.id, exc)

    def _answer_safe(self, cb_id: str, text: str = "", show_alert: bool = False) -> None:
        try:
            self._client.answer_callback_query(cb_id, text=text, show_alert=show_alert)
        except TelegramError as exc:
            logger.warning("answerCallbackQuery failed: %s", exc)

    def _filter_bannable_ips(self, ips: Sequence[str], now: int) -> list[str]:
        already = self._storage.active_ban_ips(now)
        valid: list[str] = []
        for raw in ips:
            addr = parse_ip(raw)
            if addr is None:
                continue
            norm = str(addr)
            if norm in already:
                continue
            if self._whitelist.reason(addr) is not None:
                continue
            valid.append(norm)
        return valid

    def _handle_callback(self, cb: dict[str, Any], update_id: int, now: int) -> None:
        cb_id = str(cb.get("id", ""))
        from_user = cb.get("from")
        msg = cb.get("message")
        data = cb.get("data")
        if (
            not isinstance(from_user, dict)
            or not isinstance(msg, dict)
            or not isinstance(data, str)
        ):
            return

        chat = msg.get("chat")
        if (
            from_user.get("id") != self._admin_id
            or not isinstance(chat, dict)
            or chat.get("id") != self._chat_id
            or chat.get("type") != "private"
        ):
            self._answer_safe(cb_id, "Unauthorized", show_alert=True)
            return

        parts = data.split(":")
        action = parts[0]
        if action in ("y", "n") and len(parts) == 2:
            token = parts[1]
            page = None
        elif action == "s" and len(parts) == 3 and parts[2].isdigit():
            token = parts[1]
            page = int(parts[2])
        else:
            self._answer_safe(cb_id, "Invalid action")
            return

        prop = self._storage.get_proposal_by_token(token)
        if (
            prop is None
            or prop.chat_id != self._chat_id
            or prop.message_id != msg.get("message_id")
        ):
            self._answer_safe(cb_id, "Proposal not found or outdated")
            return
        if compute_ips_hash(prop.ips) != prop.ips_hash:
            self._answer_safe(cb_id, "Proposal integrity check failed", show_alert=True)
            return

        lang = self._cfg.language
        if action == "s" and page is not None:
            text, markup = ip_page_message(
                prop.ips, prop.token, page, self._cfg.telegram.ip_page_size, lang
            )
            self._client.send_message(self._chat_id, text, reply_markup=markup)
            self._answer_safe(cb_id)
            return

        decision = "yes" if action == "y" else "no"
        bannable = self._filter_bannable_ips(prop.ips, now) if decision == "yes" else []
        ban_ttl = self._cfg.ban.duration_days * 86400
        ok, batch, new_ips = self._storage.decide_proposal(
            proposal_id=prop.id,
            decision=decision,
            user_id=self._admin_id,
            update_id=update_id,
            decided_at=now,
            ban_expires_at=now + ban_ttl,
            ips_to_ban=bannable,
        )
        if not ok:
            self._clear_markup_safe(prop)
            self._answer_safe(
                cb_id, "Already decided or expired" if lang == "en" else "Уже решено или истекло"
            )
            return

        self._clear_markup_safe(prop)
        if decision == "no":
            self._storage.add_audit(
                now, "proposal_declined", f"tg:{self._admin_id}", {"proposal_id": prop.id}
            )
            self._answer_safe(cb_id, "Declined" if lang == "en" else "Отклонено")
            self._client.send_message(
                self._chat_id,
                f"Incident #{prop.incident_id}: declined, 0 IPs banned."
                if lang == "en"
                else f"Инцидент #{prop.incident_id}: отклонено, 0 IP забанено.",
            )
            return

        if batch is None:
            raise RuntimeError("missing batch after 'yes' decision")
        if not new_ips:
            self._answer_safe(cb_id, "No new IPs to ban" if lang == "en" else "Нет новых IP")
            self._client.send_message(
                self._chat_id,
                f"Incident #{prop.incident_id}: all IPs already banned or whitelisted."
                if lang == "en"
                else f"Инцидент #{prop.incident_id}: все IP уже забанены или в белом списке.",
            )
            return

        try:
            self._blocker.apply([(ip, ban_ttl) for ip in new_ips])
        except BlockerError as exc:
            self._storage.mark_bans_removed(new_ips, now, "apply_failed")
            self._storage.add_audit(
                now, "ban_apply_failed", f"tg:{self._admin_id}", {"batch_id": batch.id}
            )
            logger.error("Failed to apply batch %d: %s", batch.id, exc)
            self._answer_safe(cb_id, "nftables error", show_alert=True)
            self._client.send_message(
                self._chat_id,
                f"Batch #{batch.id} failed to apply in nftables."
                if lang == "en"
                else f"Партия #{batch.id}: ошибка применения в nftables.",
            )
            return

        self._storage.add_audit(
            now,
            "ban_applied",
            f"tg:{self._admin_id}",
            {"batch_id": batch.id, "count": len(new_ips)},
        )
        self._answer_safe(cb_id, "Banned" if lang == "en" else "Забанено")
        days = self._cfg.ban.duration_days
        self._client.send_message(
            self._chat_id,
            f"Batch #{batch.id}: banned {len(new_ips)} IP(s) for {days}d."
            if lang == "en"
            else f"Партия #{batch.id}: забанено {len(new_ips)} IP на {days} дн.",
        )

    def _handle_message(self, msg: dict[str, Any], now: int) -> None:
        from_user = msg.get("from")
        chat = msg.get("chat")
        text = msg.get("text")
        if (
            not isinstance(from_user, dict)
            or not isinstance(chat, dict)
            or not isinstance(text, str)
        ):
            return
        if (
            from_user.get("id") != self._admin_id
            or chat.get("id") != self._chat_id
            or chat.get("type") != "private"
        ):
            return

        parts = text.strip().split()
        if not parts or not parts[0].startswith("/"):
            return
        cmd = parts[0].split("@", 1)[0].lower()
        lang = self._cfg.language

        if cmd == "/status":
            active = self._storage.active_incident()
            bans = self._storage.active_bans(now)
            pending = self._storage.pending_proposals()
            if lang == "en":
                reply = (
                    f"[{self._cfg.site_name}] Status\n"
                    f"Active incident: {active.id if active else 'none'}\n"
                    f"Active bans: {len(bans)}\n"
                    f"Pending proposals: {len(pending)}"
                )
            else:
                reply = (
                    f"[{self._cfg.site_name}] Статус\n"
                    f"Активный инцидент: {active.id if active else 'нет'}\n"
                    f"Активных банов: {len(bans)}\n"
                    f"Ожидают решения: {len(pending)}"
                )
            self._client.send_message(self._chat_id, reply)
        elif cmd == "/bans":
            bans = self._storage.active_bans(now)
            if not bans:
                self._client.send_message(
                    self._chat_id, "No active bans." if lang == "en" else "Активных банов нет."
                )
                return
            limit = self._cfg.telegram.ip_page_size
            lines = [
                f"{b.ip} (batch #{b.batch_id}, {_fmt_duration(b.expires_at - now, lang)})"
                for b in bans[:limit]
            ]
            if len(bans) > limit:
                lines.append(
                    f"...and {len(bans) - limit} more"
                    if lang == "en"
                    else f"...и ещё {len(bans) - limit}"
                )
            self._client.send_message(self._chat_id, "\n".join(lines))
        elif cmd == "/unban" and len(parts) == 2:
            try:
                norm = str(ipaddress.ip_address(parts[1]))
            except ValueError:
                self._client.send_message(
                    self._chat_id, "Invalid IP." if lang == "en" else "Некорректный IP."
                )
                return
            try:
                self._blocker.remove([norm])
            except BlockerError as exc:
                logger.error("Telegram /unban failed: %s", exc)
                self._client.send_message(
                    self._chat_id, "nftables error." if lang == "en" else "Ошибка nftables."
                )
                return
            removed = self._storage.mark_bans_removed([norm], now, "tg_unban")
            self._storage.add_audit(now, "unban", f"tg:{self._admin_id}", {"ip": norm})
            self._client.send_message(
                self._chat_id,
                f"Unbanned {norm} ({removed} record)."
                if lang == "en"
                else f"Разбанен {norm} (записей: {removed}).",
            )
        elif cmd == "/unban_batch" and len(parts) == 2 and parts[1].isdigit():
            batch_id = int(parts[1])
            ips = self._storage.batch_active_ips(batch_id)
            if ips:
                try:
                    self._blocker.remove(ips)
                except BlockerError as exc:
                    logger.error("Telegram /unban_batch failed: %s", exc)
                    self._client.send_message(
                        self._chat_id, "nftables error." if lang == "en" else "Ошибка nftables."
                    )
                    return
                self._storage.mark_batch_removed(batch_id, now, "tg_unban_batch")
            self._storage.add_audit(
                now,
                "unban_batch",
                f"tg:{self._admin_id}",
                {"batch_id": batch_id, "count": len(ips)},
            )
            self._client.send_message(
                self._chat_id,
                f"Batch #{batch_id} unbanned ({len(ips)} IP)."
                if lang == "en"
                else f"Партия #{batch_id} разбанена ({len(ips)} IP).",
            )
        elif cmd == "/test":
            self._client.send_message(
                self._chat_id,
                f"[{self._cfg.site_name}] Test alert OK (no ban)."
                if lang == "en"
                else f"[{self._cfg.site_name}] Тестовое уведомление OK (без бана).",
            )
