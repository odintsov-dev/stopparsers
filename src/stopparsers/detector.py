"""Per-IP features of filter enumeration and selection of ban candidates."""

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from stopparsers.botverify import REASON_VERIFIED_BOT, BotVerifier
from stopparsers.config import DetectorConfig
from stopparsers.logformat import LogRecord
from stopparsers.whitelist import REASON_INVALID, IPAddress, Whitelist, parse_ip

WEAK_FEW_REQUESTS = "few_requests"
WEAK_FEW_COMBOS = "few_combos"
WEAK_NO_SUCCESS = "no_success"

BLOCKED_STATUSES = frozenset({429, 444, 503})
_PAGE_RE = re.compile(r"/page/\d+/?$")


@dataclass(slots=True)
class IPStats:
    total: int = 0
    filter_requests: int = 0
    multi_value: int = 0
    combos: set[str] = field(default_factory=set)
    s2xx: int = 0
    s3xx: int = 0
    blocked: int = 0
    s5xx: int = 0
    static: int = 0
    user_agents: Counter[str] = field(default_factory=Counter)
    first_ts: int = 0
    last_ts: int = 0


@dataclass(frozen=True, slots=True)
class Candidate:
    ip: str
    filter_requests: int
    combos: int
    multi_value: int
    s2xx: int
    s3xx: int
    blocked: int
    s5xx: int
    static: int
    total: int
    user_agent: str
    first_ts: int
    last_ts: int
    weak_reason: str | None = None
    fake_bot: bool = False


@dataclass(slots=True)
class Analysis:
    start: int
    end: int
    requests: int = 0
    filter_requests: int = 0
    filter_2xx: int = 0
    filter_3xx: int = 0
    filter_blocked: int = 0
    filter_5xx: int = 0
    ips_total: int = 0
    ips_with_filters: int = 0
    candidates: list[Candidate] = field(default_factory=list)
    weak: list[Candidate] = field(default_factory=list)
    excluded: list[tuple[str, str]] = field(default_factory=list)

    def excluded_counts(self) -> Counter[str]:
        return Counter(reason for _, reason in self.excluded)

    def top_user_agents(self, limit: int = 5) -> list[tuple[str, int]]:
        """Most common User-Agents among candidates, with the number of IPs using each."""
        return Counter(c.user_agent for c in self.candidates).most_common(limit)


@dataclass(frozen=True, slots=True)
class _Classified:
    is_filter: bool
    is_static: bool
    combo: str = ""
    multi_value: bool = False


class Detector:
    def __init__(self, cfg: DetectorConfig) -> None:
        self.cfg = cfg
        self._filter_params = [re.compile(p, re.IGNORECASE) for p in cfg.filter_params]
        self._filter_paths = [re.compile(p, re.IGNORECASE) for p in cfg.filter_paths]
        self._ignore_paths = [re.compile(p, re.IGNORECASE) for p in cfg.ignore_paths]
        self._ignore_params = [re.compile(p, re.IGNORECASE) for p in cfg.ignore_params]
        self._methods = frozenset(m.upper() for m in cfg.methods)
        self._static_ext = frozenset(e.lower().lstrip(".") for e in cfg.static_extensions)

    def classify(self, method: str, target: str) -> _Classified:
        try:
            parts = urlsplit(target)
        except ValueError:
            return _Classified(False, False)
        path = unquote(parts.path)
        last_segment = path.rsplit("/", 1)[-1]
        ext = last_segment.rpartition(".")[2].lower() if "." in last_segment else ""
        is_static = ext in self._static_ext
        if is_static or method.upper() not in self._methods:
            return _Classified(False, is_static)
        if any(r.search(path) for r in self._ignore_paths):
            return _Classified(False, False)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if any(r.search(k) for k, _ in params for r in self._ignore_params):
            return _Classified(False, False)
        filters = [
            (k.lower(), v) for k, v in params if any(r.search(k) for r in self._filter_params)
        ]
        path_hit = any(r.search(path) for r in self._filter_paths)
        if not filters and not path_hit:
            return _Classified(False, False)
        norm_path = _PAGE_RE.sub("/", path.lower())
        if not norm_path.endswith("/"):
            norm_path += "/"
        values = sorted(f"{k}={_normalize_value(v)}" for k, v in filters)
        multi = any("," in v for _, v in filters)
        return _Classified(True, False, norm_path + "?" + "&".join(values), multi)

    def collect(self, records: Iterable[LogRecord], analysis: Analysis) -> dict[str, IPStats]:
        stats: dict[str, IPStats] = {}
        for rec in records:
            st = stats.get(rec.ip)
            if st is None:
                st = stats[rec.ip] = IPStats(first_ts=rec.ts, last_ts=rec.ts)
            analysis.requests += 1
            st.total += 1
            st.first_ts = min(st.first_ts, rec.ts)
            st.last_ts = max(st.last_ts, rec.ts)
            cls = self.classify(rec.method, rec.target)
            if cls.is_static:
                st.static += 1
                continue
            if not cls.is_filter:
                continue
            analysis.filter_requests += 1
            st.filter_requests += 1
            st.combos.add(cls.combo)
            st.multi_value += cls.multi_value
            st.user_agents[rec.user_agent] += 1
            status = rec.status
            if 200 <= status < 300:
                st.s2xx += 1
                analysis.filter_2xx += 1
            elif 300 <= status < 400:
                st.s3xx += 1
                analysis.filter_3xx += 1
            elif status in BLOCKED_STATUSES:
                st.blocked += 1
                analysis.filter_blocked += 1
            elif status >= 500:
                st.s5xx += 1
                analysis.filter_5xx += 1
        analysis.ips_total = len(stats)
        return stats

    def select(
        self,
        stats: dict[str, IPStats],
        whitelist: Whitelist,
        analysis: Analysis,
        *,
        bot_verifier: BotVerifier | None = None,
    ) -> Analysis:
        merged: dict[str, tuple[IPAddress, IPStats]] = {}
        for raw_ip, st in stats.items():
            if not st.filter_requests:
                continue
            addr = parse_ip(raw_ip)
            if addr is None:
                analysis.excluded.append((raw_ip, REASON_INVALID))
                continue
            key = str(addr)
            if key in merged:
                _merge(merged[key][1], st)
            else:
                merged[key] = (addr, st)
        analysis.ips_with_filters = len(merged)
        for ip, (addr, st) in merged.items():
            reason = whitelist.reason(addr)
            if reason:
                analysis.excluded.append((ip, reason))
                continue
            fake_bot = False
            if bot_verifier is not None:
                top_ua = st.user_agents.most_common(1)[0][0] if st.user_agents else ""
                bot_res = bot_verifier.check(addr, top_ua)
                if bot_res.verified:
                    analysis.excluded.append((ip, REASON_VERIFIED_BOT))
                    continue
                fake_bot = bot_res.fake_bot
            weak = self._weak_reason(st)
            cand = _candidate(ip, st, weak, fake_bot=fake_bot)
            (analysis.weak if weak else analysis.candidates).append(cand)
        analysis.candidates.sort(key=_order)
        analysis.weak.sort(key=_order)
        analysis.excluded.sort()
        return analysis

    def analyze(
        self,
        records: Iterable[LogRecord],
        whitelist: Whitelist,
        start: int,
        end: int,
        *,
        bot_verifier: BotVerifier | None = None,
    ) -> Analysis:
        analysis = Analysis(start=start, end=end)
        stats = self.collect(records, analysis)
        return self.select(stats, whitelist, analysis, bot_verifier=bot_verifier)

    def _weak_reason(self, st: IPStats) -> str | None:
        if st.filter_requests < self.cfg.min_filter_requests:
            return WEAK_FEW_REQUESTS
        if len(st.combos) < self.cfg.min_distinct_combos:
            return WEAK_FEW_COMBOS
        if self.cfg.require_success and not st.s2xx:
            return WEAK_NO_SUCCESS
        return None


def _order(c: Candidate) -> tuple[int, int, str]:
    return (-c.filter_requests, -c.combos, c.ip)


def _normalize_value(value: str) -> str:
    return ",".join(sorted(part.strip().lower() for part in value.split(",")))


def _merge(into: IPStats, other: IPStats) -> None:
    into.total += other.total
    into.filter_requests += other.filter_requests
    into.multi_value += other.multi_value
    into.combos |= other.combos
    into.s2xx += other.s2xx
    into.s3xx += other.s3xx
    into.blocked += other.blocked
    into.s5xx += other.s5xx
    into.static += other.static
    into.user_agents.update(other.user_agents)
    into.first_ts = min(into.first_ts, other.first_ts)
    into.last_ts = max(into.last_ts, other.last_ts)


def _candidate(ip: str, st: IPStats, weak: str | None, *, fake_bot: bool = False) -> Candidate:
    ua = st.user_agents.most_common(1)[0][0] if st.user_agents else ""
    return Candidate(
        ip=ip,
        filter_requests=st.filter_requests,
        combos=len(st.combos),
        multi_value=st.multi_value,
        s2xx=st.s2xx,
        s3xx=st.s3xx,
        blocked=st.blocked,
        s5xx=st.s5xx,
        static=st.static,
        total=st.total,
        user_agent=ua,
        first_ts=st.first_ts,
        last_ts=st.last_ts,
        weak_reason=weak,
        fake_bot=fake_bot,
    )
