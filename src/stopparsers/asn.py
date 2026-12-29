"""Offline ASN lookup using standard-library parsing of IPtoASN TSV or CIDR CSV/TSV files."""

import csv
import gzip
import ipaddress
import logging
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from stopparsers.whitelist import IPAddress, parse_ip

logger = logging.getLogger(__name__)


class AsnError(Exception):
    """Error loading an offline ASN database."""


@dataclass(frozen=True, slots=True)
class AsnInfo:
    asn: int
    org: str
    country: str = ""

    @property
    def label(self) -> str:
        return f"AS{self.asn}"

    def format(self) -> str:
        parts = [self.label]
        if self.org:
            parts.append(self.org)
        if self.country:
            parts.append(f"({self.country})")
        return " ".join(parts)


class _RangeTable:
    __slots__ = ("_prefix_max_end", "_ranges", "_starts")

    def __init__(self, entries: Sequence[tuple[int, int, AsnInfo]]) -> None:
        ordered = sorted(entries, key=lambda item: (item[0], -(item[1] - item[0])))
        self._ranges = ordered
        self._starts = [item[0] for item in ordered]
        prefix_max: list[int] = []
        current_max = -1
        for _, end, _ in ordered:
            if end > current_max:
                current_max = end
            prefix_max.append(current_max)
        self._prefix_max_end = prefix_max

    def __len__(self) -> int:
        return len(self._ranges)

    def lookup(self, ip_int: int) -> AsnInfo | None:
        idx = bisect_right(self._starts, ip_int) - 1
        best_span: int | None = None
        best_info: AsnInfo | None = None
        while idx >= 0 and self._prefix_max_end[idx] >= ip_int:
            start, end, info = self._ranges[idx]
            if start <= ip_int <= end:
                span = end - start
                if best_span is None or span < best_span:
                    best_span = span
                    best_info = info
                    if span == 0:
                        break
            idx -= 1
        return best_info


def _parse_asn(raw: str) -> int | None:
    text = raw.strip().upper()
    if text.startswith("AS"):
        text = text[2:]
    if not text.isdigit():
        return None
    value = int(text)
    return value if value > 0 else None


def _clean_country(raw: str) -> str:
    text = raw.strip().upper()
    if not text or text == "NONE" or text == "-":
        return ""
    return text


def _parse_iptoasn_fields(fields: Sequence[str]) -> tuple[int, int, int, AsnInfo] | None:
    if len(fields) < 3:
        return None
    try:
        start_addr = ipaddress.ip_address(fields[0].strip())
        end_addr = ipaddress.ip_address(fields[1].strip())
    except ValueError:
        return None
    if start_addr.version != end_addr.version:
        return None
    start_int = int(start_addr)
    end_int = int(end_addr)
    if end_int < start_int:
        return None
    asn = _parse_asn(fields[2])
    if asn is None:
        return None
    country = _clean_country(fields[3]) if len(fields) >= 4 else ""
    org = fields[4].strip() if len(fields) >= 5 else ""
    return start_addr.version, start_int, end_int, AsnInfo(asn=asn, org=org, country=country)


def _parse_cidr_fields(fields: Sequence[str]) -> tuple[int, int, int, AsnInfo] | None:
    if len(fields) < 2:
        return None
    try:
        net = ipaddress.ip_network(fields[0].strip(), strict=False)
    except ValueError:
        return None
    asn = _parse_asn(fields[1])
    if asn is None:
        return None
    org = fields[2].strip() if len(fields) >= 3 else ""
    country = _clean_country(fields[3]) if len(fields) >= 4 else ""
    return (
        net.version,
        int(net.network_address),
        int(net.broadcast_address),
        AsnInfo(asn=asn, org=org, country=country),
    )


def _parse_line(raw_line: str) -> tuple[int, int, int, AsnInfo] | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    if "\t" in line:
        fields = line.split("\t")
        parsed = _parse_iptoasn_fields(fields)
        if parsed is not None:
            return parsed
        return _parse_cidr_fields(fields)
    fields = next(csv.reader([line]), [])
    return _parse_cidr_fields(fields)


def _open_text(path: Path) -> TextIO:
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


class AsnDatabase:
    """In-memory sorted IPv4/IPv6 ASN range table loaded from a local file."""

    def __init__(
        self,
        v4_entries: Sequence[tuple[int, int, AsnInfo]] = (),
        v6_entries: Sequence[tuple[int, int, AsnInfo]] = (),
    ) -> None:
        self._v4 = _RangeTable(v4_entries)
        self._v6 = _RangeTable(v6_entries)

    def __len__(self) -> int:
        return len(self._v4) + len(self._v6)

    @classmethod
    def load(cls, path: str | Path) -> "AsnDatabase":
        db_path = Path(path)
        if not db_path.is_file():
            raise AsnError(f"ASN database not found: {db_path}")
        v4: list[tuple[int, int, AsnInfo]] = []
        v6: list[tuple[int, int, AsnInfo]] = []
        try:
            with _open_text(db_path) as fh:
                for line in fh:
                    parsed = _parse_line(line)
                    if parsed is None:
                        continue
                    version, start_int, end_int, info = parsed
                    if version == 4:
                        v4.append((start_int, end_int, info))
                    else:
                        v6.append((start_int, end_int, info))
        except (OSError, EOFError, csv.Error) as exc:
            raise AsnError(f"Failed to read ASN database {db_path}: {exc}") from exc
        return cls(v4, v6)

    def lookup(self, ip: str | IPAddress) -> AsnInfo | None:
        addr = parse_ip(ip) if isinstance(ip, str) else ip
        if addr is None:
            return None
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped is not None:
                return self._v4.lookup(int(addr.ipv4_mapped))
            return self._v6.lookup(int(addr))
        return self._v4.lookup(int(addr))

    def summarize(self, ips: Iterable[str], limit: int = 5) -> list[tuple[AsnInfo, int]]:
        counts: Counter[int] = Counter()
        info_by_asn: dict[int, AsnInfo] = {}
        for raw_ip in ips:
            info = self.lookup(raw_ip)
            if info is None:
                continue
            counts[info.asn] += 1
            if info.asn not in info_by_asn or (not info_by_asn[info.asn].org and info.org):
                info_by_asn[info.asn] = info
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[: max(limit, 0)]
        return [(info_by_asn[asn], count) for asn, count in ranked]


def load_asn_database(path: str | Path) -> AsnDatabase | None:
    """Load an optional ASN database path; return None if unset or unreadable."""
    raw = str(path).strip()
    if not raw:
        return None
    try:
        return AsnDatabase.load(raw)
    except AsnError as exc:
        logger.warning("%s", exc)
        return None
