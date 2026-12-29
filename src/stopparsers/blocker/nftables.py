"""nftables blocker managing only the ``inet stopparsers`` table."""

import ipaddress
import json
import subprocess
from collections.abc import Callable, Sequence

from stopparsers.blocker.base import ActiveBan, BlockerError

TABLE_FAMILY = "inet"
TABLE_NAME = "stopparsers"
SET_V4 = "ban4"
SET_V6 = "ban6"
CHAIN_NAME = "prerouting"
CHAIN_PRIORITY = -150
DEFAULT_TIMEOUT_SECONDS = 15.0

Runner = Callable[[list[str], str | None], subprocess.CompletedProcess[str]]


def _default_runner(cmd: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603 - fixed binary and args, shell=False
            cmd,
            input=stdin,
            text=True,
            capture_output=True,
            shell=False,
            timeout=DEFAULT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BlockerError(f"nft execution failed: {exc}") from exc


def _normalize_ip(raw: str) -> tuple[str, int]:
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise BlockerError(f"invalid IP address {raw!r}") from exc
    return str(addr), addr.version


def _format_ports(ports: Sequence[int]) -> str:
    unique = sorted(set(ports))
    if not unique:
        raise BlockerError("ports must not be empty")
    if len(unique) == 1:
        return str(unique[0])
    return "{ " + ", ".join(str(p) for p in unique) + " }"


class NftablesBlocker:
    """Manages ``inet stopparsers`` with ``ban4``/``ban6`` timeout sets."""

    def __init__(
        self,
        *,
        ports: Sequence[int] = (80, 443),
        nft_bin: str = "nft",
        runner: Runner | None = None,
    ) -> None:
        self._ports = tuple(sorted(set(ports)))
        if not self._ports or any(not 1 <= p <= 65535 for p in self._ports):
            raise BlockerError("invalid ports configuration")
        self._nft = nft_bin
        self._run = runner or _default_runner

    def _exec(
        self, args: list[str], *, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return self._run([self._nft, *args], stdin)

    def _table_exists(self) -> bool:
        res = self._exec(["list", "table", TABLE_FAMILY, TABLE_NAME])
        return res.returncode == 0

    def ensure(self) -> None:
        if self._table_exists():
            return
        tcp_ports = _format_ports(self._ports)
        lines = [
            f"table {TABLE_FAMILY} {TABLE_NAME} {{",
            f"  set {SET_V4} {{ type ipv4_addr; flags timeout; }}",
            f"  set {SET_V6} {{ type ipv6_addr; flags timeout; }}",
            f"  chain {CHAIN_NAME} {{",
            f"    type filter hook prerouting priority {CHAIN_PRIORITY}; policy accept;",
            f"    ip saddr @{SET_V4} tcp dport {tcp_ports} drop",
            f"    ip6 saddr @{SET_V6} tcp dport {tcp_ports} drop",
        ]
        if 443 in self._ports:
            lines.append(f"    ip saddr @{SET_V4} udp dport 443 drop")
            lines.append(f"    ip6 saddr @{SET_V6} udp dport 443 drop")
        lines.extend(["  }", "}"])
        script = "\n".join(lines) + "\n"
        res = self._exec(["-f", "-"], stdin=script)
        if res.returncode != 0:
            err = res.stderr.strip() or f"exit {res.returncode}"
            raise BlockerError(f"failed to create nftables table: {err}")

    def apply(self, bans: Sequence[tuple[str, int]]) -> None:
        if not bans:
            return
        v4: list[tuple[str, int]] = []
        v6: list[tuple[str, int]] = []
        expected: set[str] = set()
        for raw_ip, ttl in bans:
            if ttl <= 0:
                raise BlockerError(f"ban TTL must be positive, got {ttl}")
            norm, version = _normalize_ip(raw_ip)
            expected.add(norm)
            if version == 4:
                v4.append((norm, ttl))
            else:
                v6.append((norm, ttl))

        self.ensure()
        commands: list[str] = []
        if v4:
            elems = ", ".join(f"{ip} timeout {ttl}s" for ip, ttl in v4)
            commands.append(f"add element {TABLE_FAMILY} {TABLE_NAME} {SET_V4} {{ {elems} }}")
        if v6:
            elems = ", ".join(f"{ip} timeout {ttl}s" for ip, ttl in v6)
            commands.append(f"add element {TABLE_FAMILY} {TABLE_NAME} {SET_V6} {{ {elems} }}")

        res = self._exec(["-f", "-"], stdin="\n".join(commands) + "\n")
        if res.returncode != 0:
            err = res.stderr.strip() or f"exit {res.returncode}"
            raise BlockerError(f"failed to apply bans: {err}")

        active = {ban.ip for ban in self.list()}
        missing = sorted(expected - active)
        if missing:
            raise BlockerError(f"nftables verification failed: {len(missing)} IP(s) missing")

    def remove(self, ips: Sequence[str]) -> None:
        if not ips or not self._table_exists():
            return
        targets_v4: set[str] = set()
        targets_v6: set[str] = set()
        for raw_ip in ips:
            norm, version = _normalize_ip(raw_ip)
            if version == 4:
                targets_v4.add(norm)
            else:
                targets_v6.add(norm)

        active = {ban.ip for ban in self.list()}
        present_v4 = sorted(targets_v4 & active)
        present_v6 = sorted(targets_v6 & active)
        commands: list[str] = []
        if present_v4:
            commands.append(
                f"delete element {TABLE_FAMILY} {TABLE_NAME} {SET_V4} {{ {', '.join(present_v4)} }}"
            )
        if present_v6:
            commands.append(
                f"delete element {TABLE_FAMILY} {TABLE_NAME} {SET_V6} {{ {', '.join(present_v6)} }}"
            )
        if not commands:
            return
        res = self._exec(["-f", "-"], stdin="\n".join(commands) + "\n")
        if res.returncode != 0:
            err = res.stderr.strip() or f"exit {res.returncode}"
            raise BlockerError(f"failed to remove bans: {err}")

    def list(self) -> list[ActiveBan]:
        if not self._table_exists():
            return []
        result: list[ActiveBan] = []
        for set_name in (SET_V4, SET_V6):
            res = self._exec(["-j", "list", "set", TABLE_FAMILY, TABLE_NAME, set_name])
            if res.returncode != 0:
                err = res.stderr.strip() or f"exit {res.returncode}"
                raise BlockerError(f"failed to list {set_name}: {err}")
            result.extend(_parse_nft_set_json(res.stdout))
        return result

    def flush(self) -> None:
        if not self._table_exists():
            return
        script = (
            f"flush set {TABLE_FAMILY} {TABLE_NAME} {SET_V4}\n"
            f"flush set {TABLE_FAMILY} {TABLE_NAME} {SET_V6}\n"
        )
        res = self._exec(["-f", "-"], stdin=script)
        if res.returncode != 0:
            err = res.stderr.strip() or f"exit {res.returncode}"
            raise BlockerError(f"failed to flush sets: {err}")


def _parse_nft_set_json(raw: str) -> list[ActiveBan]:
    if not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BlockerError(f"invalid nft JSON output: {exc}") from exc

    bans: list[ActiveBan] = []
    for item in data.get("nftables", []):
        set_obj = item.get("set")
        if not isinstance(set_obj, dict):
            continue
        for entry in set_obj.get("elem", []):
            if isinstance(entry, str):
                norm, _ = _normalize_ip(entry)
                bans.append(ActiveBan(ip=norm, ttl_seconds=None))
            elif isinstance(entry, dict) and isinstance(entry.get("elem"), dict):
                elem = entry["elem"]
                val = elem.get("val")
                if not isinstance(val, str):
                    continue
                norm, _ = _normalize_ip(val)
                ttl = elem.get("expires")
                if not isinstance(ttl, int):
                    ttl = elem.get("timeout") if isinstance(elem.get("timeout"), int) else None
                bans.append(ActiveBan(ip=norm, ttl_seconds=ttl))
    return bans
