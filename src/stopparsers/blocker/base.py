"""Base interface and types for IP blockers."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


class BlockerError(Exception):
    """Raised when the firewall backend fails or cannot be verified."""


@dataclass(frozen=True, slots=True)
class ActiveBan:
    ip: str
    ttl_seconds: int | None = None


class Blocker(Protocol):
    def ensure(self) -> None:
        """Ensure the blocker table, sets, and rules exist."""
        ...

    def apply(self, bans: Sequence[tuple[str, int]]) -> None:
        """Apply (ip, ttl_seconds) bans and verify they are active."""
        ...

    def remove(self, ips: Sequence[str]) -> None:
        """Remove IPs from active bans."""
        ...

    def list(self) -> list[ActiveBan]:
        """Return currently active bans in the blocker."""
        ...

    def flush(self) -> None:
        """Remove all active bans managed by this blocker."""
        ...
