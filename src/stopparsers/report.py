"""Human-readable and JSON rendering of an analysis."""

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from stopparsers.asn import AsnDatabase
from stopparsers.detector import Analysis, Candidate
from stopparsers.logreader import WindowReport

_MESSAGES = {
    "ru": {
        "title": "{site} · анализ {start}–{end} ({tz})",
        "files": "Файлы: {files} · прочитано {mb} МБ · строк в окне {lines}",
        "incomplete": (
            "⚠ Окно восстановлено не полностью: {reasons}. Бан по такому отчёту не предлагать."
        ),
        "no_files": "лог не найден",
        "no_recent_entries": "в окне нет записей",
        "log_starts_after_window": "лог начинается позже начала окна",
        "byte_limit": "превышен лимит logs.max_bytes_per_scan",
        "format_mismatch": "большая часть строк не совпала с logs.format",
        "filters": ("Запросов к фильтрам: {n} (2xx {s2}, 3xx {s3}, отказы nginx {bl}, 5xx {s5})"),
        "ips": "IP всего: {total}, с запросами к фильтрам: {filters}",
        "candidates": "Кандидаты в бан: {n}",
        "weak": "Слабые совпадения (в бан не входят): {n} ({detail})",
        "excluded": "Исключены: {detail}",
        "top_ua": "Частые User-Agent кандидатов:",
        "ua_line": "  {n:>5} IP  {ua}",
        "top_asn": "Частые ASN кандидатов:",
        "asn_line": "  {n:>5} IP  {asn}",
        "columns": ("IP", "запр", "комб", "мульт", "2xx", "откл", "стат", "User-Agent"),
        "more": "… и ещё {n}",
        "weak_title": "Слабые совпадения:",
        "none": "нет",
        "few_requests": "мало запросов",
        "few_combos": "мало комбинаций",
        "no_success": "нет 2xx",
        "whitelist": "белый список",
        "server": "адреса сервера",
        "special": "служебные сети",
        "invalid": "некорректный IP",
        "verified_bot": "подтверждённые боты",
    },
    "en": {
        "title": "{site} · analysis {start}–{end} ({tz})",
        "files": "Files: {files} · read {mb} MB · lines in window {lines}",
        "incomplete": "⚠ Window is incomplete: {reasons}. Do not offer a ban based on this report.",
        "no_files": "log not found",
        "no_recent_entries": "no entries in the window",
        "log_starts_after_window": "log starts after the window start",
        "byte_limit": "logs.max_bytes_per_scan exceeded",
        "format_mismatch": "most lines do not match logs.format",
        "filters": "Filter requests: {n} (2xx {s2}, 3xx {s3}, rejected by nginx {bl}, 5xx {s5})",
        "ips": "IPs total: {total}, with filter requests: {filters}",
        "candidates": "Ban candidates: {n}",
        "weak": "Weak matches (not in ban list): {n} ({detail})",
        "excluded": "Excluded: {detail}",
        "top_ua": "Common candidate User-Agents:",
        "ua_line": "  {n:>5} IPs  {ua}",
        "top_asn": "Common candidate ASNs:",
        "asn_line": "  {n:>5} IPs  {asn}",
        "columns": ("IP", "reqs", "cmbs", "multi", "2xx", "rejc", "stat", "User-Agent"),
        "more": "… and {n} more",
        "weak_title": "Weak matches:",
        "none": "none",
        "few_requests": "few requests",
        "few_combos": "few combinations",
        "no_success": "no 2xx",
        "whitelist": "whitelist",
        "server": "server addresses",
        "special": "special-purpose networks",
        "invalid": "invalid IP",
        "verified_bot": "verified bots",
    },
}


def _fmt_time(ts: int, tz: ZoneInfo, with_date: bool) -> str:
    dt = datetime.fromtimestamp(ts, tz)
    return dt.strftime("%Y-%m-%d %H:%M" if with_date else "%H:%M")


def _num(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def _cells(ip: object, *values: object) -> str:
    *nums, ua = values
    return f"{ip!s:<40}" + "".join(f" {v!s:>5}" for v in nums) + f"  {ua}"


def _row(c: Candidate) -> str:
    ua = c.user_agent if len(c.user_agent) <= 60 else c.user_agent[:59] + "…"
    label = f"[FAKE BOT] {ua or '-'}" if c.fake_bot else (ua or "-")
    return _cells(
        c.ip, c.filter_requests, c.combos, c.multi_value, c.s2xx, c.blocked, c.static, label
    )


def render_text(
    analysis: Analysis,
    window: WindowReport,
    *,
    site: str,
    tz: ZoneInfo,
    language: str = "ru",
    show: int = 30,
    show_weak: bool = False,
    asn_db: AsnDatabase | None = None,
) -> str:
    m = _MESSAGES[language]
    same_day = (
        datetime.fromtimestamp(analysis.start, tz).date()
        == datetime.fromtimestamp(analysis.end, tz).date()
    )
    lines = [
        m["title"].format(
            site=site,
            start=_fmt_time(analysis.start, tz, True),
            end=_fmt_time(analysis.end, tz, not same_day),
            tz=tz.key,
        ),
        m["files"].format(
            files=", ".join(p.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] for p in window.files)
            or m["none"],
            mb=f"{window.bytes_read / 1_000_000:.1f}",
            lines=_num(window.lines_in_window),
        ),
    ]
    if not window.complete:
        lines.append(m["incomplete"].format(reasons="; ".join(m[r] for r in window.reasons)))
    lines += [
        "",
        m["filters"].format(
            n=_num(analysis.filter_requests),
            s2=_num(analysis.filter_2xx),
            s3=_num(analysis.filter_3xx),
            bl=_num(analysis.filter_blocked),
            s5=_num(analysis.filter_5xx),
        ),
        m["ips"].format(total=_num(analysis.ips_total), filters=_num(analysis.ips_with_filters)),
        m["candidates"].format(n=_num(len(analysis.candidates))),
    ]
    weak_counts: dict[str, int] = {}
    for c in analysis.weak:
        weak_counts[c.weak_reason or ""] = weak_counts.get(c.weak_reason or "", 0) + 1
    weak_detail = ", ".join(f"{m[k]} {v}" for k, v in weak_counts.items()) or m["none"]
    lines.append(m["weak"].format(n=_num(len(analysis.weak)), detail=weak_detail))
    excluded = analysis.excluded_counts()
    if excluded:
        detail = ", ".join(f"{m[k]} {v}" for k, v in sorted(excluded.items()))
        lines.append(m["excluded"].format(detail=detail))

    top = analysis.top_user_agents()
    if top:
        lines += ["", m["top_ua"]]
        lines += [m["ua_line"].format(n=n, ua=ua or "-") for ua, n in top]

    if asn_db is not None and analysis.candidates:
        top_asns = asn_db.summarize(c.ip for c in analysis.candidates)
        if top_asns:
            lines += ["", m["top_asn"]]
            lines += [m["asn_line"].format(n=n, asn=info.format()) for info, n in top_asns]

    def table(items: list[Candidate]) -> list[str]:
        out = [_cells(*m["columns"])] + [_row(c) for c in items[:show]]
        if len(items) > show:
            out.append(m["more"].format(n=_num(len(items) - show)))
        return out

    if analysis.candidates and show > 0:
        lines += ["", *table(analysis.candidates)]
    if show_weak and analysis.weak and show > 0:
        lines += ["", m["weak_title"], *table(analysis.weak)]
    return "\n".join(lines)


def to_json(
    analysis: Analysis,
    window: WindowReport,
    *,
    asn_db: AsnDatabase | None = None,
) -> dict[str, Any]:
    def cand(c: Candidate) -> dict[str, Any]:
        item: dict[str, Any] = {
            "ip": c.ip,
            "filter_requests": c.filter_requests,
            "combos": c.combos,
            "multi_value": c.multi_value,
            "status_2xx": c.s2xx,
            "status_3xx": c.s3xx,
            "blocked": c.blocked,
            "status_5xx": c.s5xx,
            "static": c.static,
            "total": c.total,
            "user_agent": c.user_agent,
            "first_ts": c.first_ts,
            "last_ts": c.last_ts,
            "weak_reason": c.weak_reason,
            "fake_bot": c.fake_bot,
        }
        if asn_db is not None:
            info = asn_db.lookup(c.ip)
            item["asn"] = (
                {"asn": info.asn, "org": info.org, "country": info.country}
                if info is not None
                else None
            )
        return item

    result: dict[str, Any] = {
        "window": {
            "start": analysis.start,
            "end": analysis.end,
            "complete": window.complete,
            "reasons": window.reasons,
            "files": window.files,
            "bytes_read": window.bytes_read,
            "lines_total": window.lines_total,
            "lines_unparsed": window.lines_unparsed,
            "lines_in_window": window.lines_in_window,
        },
        "totals": {
            "requests": analysis.requests,
            "filter_requests": analysis.filter_requests,
            "filter_2xx": analysis.filter_2xx,
            "filter_3xx": analysis.filter_3xx,
            "filter_blocked": analysis.filter_blocked,
            "filter_5xx": analysis.filter_5xx,
            "ips_total": analysis.ips_total,
            "ips_with_filters": analysis.ips_with_filters,
        },
        "candidates": [cand(c) for c in analysis.candidates],
        "weak": [cand(c) for c in analysis.weak],
        "excluded": [{"ip": ip, "reason": reason} for ip, reason in analysis.excluded],
    }
    if asn_db is not None:
        result["top_asns"] = [
            {"asn": info.asn, "org": info.org, "country": info.country, "count": count}
            for info, count in asn_db.summarize(c.ip for c in analysis.candidates)
        ]
    return result
