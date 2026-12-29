"""Addresses that must never be banned."""

import ipaddress
from collections.abc import Iterable
from pathlib import Path

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

REASON_INVALID = "invalid"
REASON_SPECIAL = "special"
REASON_SERVER = "server"
REASON_WHITELIST = "whitelist"

# Explicit list instead of ``is_private``: that flag also covers documentation ranges
# (192.0.2.0/24, 2001:db8::/32), which are legitimate in tests.
_SPECIAL_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def parse_ip(value: str) -> IPAddress | None:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def local_addresses(proc: Path = Path("/proc")) -> set[IPAddress]:
    """Addresses assigned to this host's interfaces (Linux), empty elsewhere."""
    result: set[IPAddress] = set()
    try:
        lines = (proc / "net" / "fib_trie").read_text().splitlines()
    except OSError:
        lines = []
    last: str | None = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|--"):
            last = stripped[3:].strip()
        elif "host LOCAL" in stripped and last:
            addr = parse_ip(last)
            if addr is not None:
                result.add(addr)
    try:
        lines6 = (proc / "net" / "if_inet6").read_text().splitlines()
    except OSError:
        lines6 = []
    for line in lines6:
        parts = line.split()
        if parts and len(parts[0]) == 32:
            raw = ":".join(parts[0][i : i + 4] for i in range(0, 32, 4))
            addr = parse_ip(raw)
            if addr is not None:
                result.add(addr)
    return result


class Whitelist:
    def __init__(
        self, networks: Iterable[str] = (), server_addresses: Iterable[IPAddress] = ()
    ) -> None:
        self._networks = tuple(ipaddress.ip_network(n, strict=False) for n in networks)
        self._server = frozenset(server_addresses)

    def reason(self, addr: IPAddress) -> str | None:
        """Why ``addr`` must not be banned, or ``None`` if it may be."""
        if addr in self._server:
            return REASON_SERVER
        if any(addr in net for net in self._networks):
            return REASON_WHITELIST
        if any(addr in net for net in _SPECIAL_NETWORKS):
            return REASON_SPECIAL
        return None
