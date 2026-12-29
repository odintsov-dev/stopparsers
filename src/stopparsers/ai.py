"""Optional AI incident commentary via any OpenAI-compatible Chat Completions API.

AI is strictly advisory (ADR-010): it adds a short text comment to reports and never
changes ban candidates, proposals, or buttons.
"""

import logging
from collections.abc import Sequence
from statistics import median
from typing import Any

from stopparsers.asn import AsnInfo
from stopparsers.config import AIConfig
from stopparsers.detector import Analysis
from stopparsers.http import HttpClient, HttpError, mask_secrets
from stopparsers.logreader import WindowReport

logger = logging.getLogger(__name__)

MAX_COMMENT_LENGTH = 600
_MAX_PROMPT_UAS = 5
_MAX_UA_LEN = 80
_MAX_PROMPT_IPS = 10


def _truncate(text: str, limit: int) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1].rstrip() + "…"


def build_summary_prompt(
    *,
    site_name: str,
    incident_id: int,
    busy: float,
    iowait: float,
    steal: float,
    groups: dict[str, float],
    analysis: Analysis,
    report: WindowReport,
    batch_ips: Sequence[str] = (),
    asn_summary: Sequence[tuple[AsnInfo, int]] = (),
    language: str = "ru",
    send_raw_ips: bool = False,
) -> tuple[str, str]:
    """Build (system_prompt, user_prompt) containing only anonymized metrics by default."""
    if language == "en":
        system_prompt = (
            "You are a concise Linux/WooCommerce SRE assistant. "
            "Based on the anonymized CPU spike summary, write 1-2 short sentences explaining "
            "whether this looks like catalog filter scraping or something else, plus one "
            "practical caution if any. Do not recommend specific IPs to ban."
        )
    else:
        system_prompt = (
            "Ты краткий SRE-помощник для серверов WooCommerce. "
            "По обезличенной сводке всплеска CPU напиши 1–2 коротких предложения: "
            "похоже ли это на перебор фильтров каталога или другую причину, и одну "
            "практическую оговорку, если нужно. Не предлагай конкретные IP для бана."
        )

    duration_min = max(1, round((analysis.end - analysis.start) / 60))
    top_groups = (
        ", ".join(
            f"{name} {pct:.0f}%"
            for name, pct in sorted(groups.items(), key=lambda kv: kv[1], reverse=True)[:5]
            if pct >= 1.0
        )
        or "-"
    )
    excluded = ", ".join(f"{k}:{v}" for k, v in sorted(analysis.excluded_counts().items())) or "-"
    fake_bots = sum(1 for c in analysis.candidates if c.fake_bot)
    multi_total = sum(c.multi_value for c in analysis.candidates)
    if analysis.candidates:
        reqs = [c.filter_requests for c in analysis.candidates]
        req_dist = f"min={min(reqs)} median={int(median(reqs))} max={max(reqs)}"
    else:
        req_dist = "-"

    top_uas = (
        "; ".join(
            f"{cnt}x {_truncate(ua or '-', _MAX_UA_LEN)}"
            for ua, cnt in analysis.top_user_agents(_MAX_PROMPT_UAS)
        )
        or "-"
    )
    lines = [
        f"site: {site_name}",
        f"incident: #{incident_id}",
        f"window_minutes: {duration_min}",
        f"window_complete: {report.complete} ({', '.join(report.reasons) or 'ok'})",
        f"cpu: busy={busy:.1f}% iowait={iowait:.1f}% steal={steal:.1f}%",
        f"process_groups: {top_groups}",
        f"requests_total: {analysis.requests}",
        (
            f"filter_requests: {analysis.filter_requests} "
            f"(2xx={analysis.filter_2xx}, 3xx={analysis.filter_3xx}, "
            f"blocked={analysis.filter_blocked}, 5xx={analysis.filter_5xx})"
        ),
        f"ips_total: {analysis.ips_total}",
        f"ips_with_filters: {analysis.ips_with_filters}",
        f"candidates: {len(analysis.candidates)} (proposed_batch: {len(batch_ips)})",
        f"weak_matches: {len(analysis.weak)}",
        f"excluded: {excluded}",
        f"fake_bots: {fake_bots}",
        f"multi_value_filter_hits: {multi_total}",
        f"candidate_filter_req_distribution: {req_dist}",
        f"top_candidate_user_agents: {top_uas}",
    ]
    if asn_summary:
        asn_text = ", ".join(f"{info.format()} ({count})" for info, count in asn_summary)
        lines.append(f"top_candidate_asns: {asn_text}")
    if send_raw_ips and batch_ips:
        sample = ", ".join(batch_ips[:_MAX_PROMPT_IPS])
        lines.append(f"sample_candidate_ips: {sample}")
    return system_prompt, "\n".join(lines)


def _extract_content(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    message = first.get("message")
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    if not isinstance(content, str):
        return None
    cleaned = _truncate(content, MAX_COMMENT_LENGTH)
    return cleaned or None


class AiCommenter:
    """Fetches a short advisory comment from an OpenAI-compatible Chat Completions API."""

    def __init__(
        self,
        cfg: AIConfig,
        *,
        api_key: str | None = None,
        http_client: HttpClient | None = None,
    ) -> None:
        self._cfg = cfg
        self._api_key = api_key or ""
        secrets = (self._api_key,) if self._api_key else ()
        self._secrets = secrets
        self._http = http_client or HttpClient(
            timeout=float(max(cfg.timeout_seconds, 1)),
            http_proxy=cfg.http_proxy,
            secrets=secrets,
        )

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled and bool(self._cfg.model)

    def comment(
        self,
        *,
        site_name: str,
        incident_id: int,
        busy: float,
        iowait: float,
        steal: float,
        groups: dict[str, float],
        analysis: Analysis,
        report: WindowReport,
        batch_ips: Sequence[str] = (),
        asn_summary: Sequence[tuple[AsnInfo, int]] = (),
        language: str = "ru",
    ) -> str | None:
        if not self.enabled:
            return None
        system_prompt, user_prompt = build_summary_prompt(
            site_name=site_name,
            incident_id=incident_id,
            busy=busy,
            iowait=iowait,
            steal=steal,
            groups=groups,
            analysis=analysis,
            report=report,
            batch_ips=batch_ips,
            asn_summary=asn_summary,
            language=language,
            send_raw_ips=self._cfg.send_raw_ips,
        )
        url = f"{self._cfg.base_url.rstrip('/')}/chat/completions"
        headers = dict(self._cfg.extra_headers)
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "model": self._cfg.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max(1, self._cfg.max_tokens),
            "temperature": 0.2,
        }
        try:
            response = self._http.post_json(
                url,
                payload,
                headers=headers,
                timeout=float(max(self._cfg.timeout_seconds, 1)),
            )
        except HttpError as exc:
            logger.warning("AI comment request failed: %s", mask_secrets(str(exc), self._secrets))
            return None
        text = _extract_content(response)
        if text is None:
            logger.warning("AI comment response did not contain message content")
        return text
