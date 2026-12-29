"""Tests for stopparsers.blocker.nftables."""

import json
import subprocess

import pytest

from stopparsers.blocker.base import BlockerError
from stopparsers.blocker.nftables import NftablesBlocker


class FakeNft:
    """In-memory mock for the ``nft`` CLI."""

    def __init__(self, *, fail_on: str | None = None, drop_on_verify: bool = False) -> None:
        self.table_exists = False
        self.ban4: dict[str, int] = {}
        self.ban6: dict[str, int] = {}
        self.commands: list[tuple[list[str], str | None]] = []
        self.fail_on = fail_on
        self.drop_on_verify = drop_on_verify

    def __call__(self, cmd: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        self.commands.append((cmd, stdin))
        args = cmd[1:]
        if self.fail_on and self.fail_on in " ".join(args):
            return subprocess.CompletedProcess(cmd, 1, "", "permission denied")
        if args == ["list", "table", "inet", "stopparsers"]:
            return subprocess.CompletedProcess(cmd, 0 if self.table_exists else 1, "", "")
        if args == ["-j", "list", "set", "inet", "stopparsers", "ban4"]:
            return subprocess.CompletedProcess(cmd, 0, self._set_json("ban4", self.ban4), "")
        if args == ["-j", "list", "set", "inet", "stopparsers", "ban6"]:
            return subprocess.CompletedProcess(cmd, 0, self._set_json("ban6", self.ban6), "")
        if args == ["-f", "-"] and stdin is not None:
            if self.fail_on and self.fail_on in stdin:
                return subprocess.CompletedProcess(cmd, 1, "", "nft syntax error")
            self._apply_script(stdin)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", f"unexpected args: {args}")

    def _set_json(self, name: str, items: dict[str, int]) -> str:
        elems = [
            {"elem": {"val": ip, "timeout": ttl, "expires": ttl}}
            for ip, ttl in sorted(items.items())
        ]
        return json.dumps({"nftables": [{"set": {"name": name, "elem": elems}}]})

    def _apply_script(self, script: str) -> None:
        for raw_line in script.splitlines():
            line = raw_line.strip()
            if line.startswith("table inet stopparsers"):
                self.table_exists = True
            elif line.startswith("flush set inet stopparsers ban4"):
                self.ban4.clear()
            elif line.startswith("flush set inet stopparsers ban6"):
                self.ban6.clear()
            elif line.startswith("add element inet stopparsers "):
                target = self.ban4 if " ban4 " in line else self.ban6
                body = line.split("{", 1)[1].rsplit("}", 1)[0]
                for chunk in body.split(","):
                    parts = chunk.strip().split()
                    ip = parts[0]
                    ttl = int(parts[2].rstrip("s"))
                    if not self.drop_on_verify:
                        target[ip] = ttl
            elif line.startswith("delete element inet stopparsers "):
                target = self.ban4 if " ban4 " in line else self.ban6
                body = line.split("{", 1)[1].rsplit("}", 1)[0]
                for chunk in body.split(","):
                    target.pop(chunk.strip(), None)


def test_apply_creates_table_adds_v4_v6_and_verifies() -> None:
    fake = FakeNft()
    blocker = NftablesBlocker(runner=fake)
    blocker.apply([("198.51.100.10", 604800), ("2001:db8:0:0::1", 3600)])

    assert fake.table_exists
    assert fake.ban4 == {"198.51.100.10": 604800}
    assert fake.ban6 == {"2001:db8::1": 3600}

    # Ensure table script contains expected hook, priority, and sets
    table_scripts = [
        stdin for _, stdin in fake.commands if stdin and "table inet stopparsers" in stdin
    ]
    assert len(table_scripts) == 1
    script = table_scripts[0]
    assert "priority -150" in script
    assert "flags timeout" in script
    assert "tcp dport { 80, 443 } drop" in script
    assert "udp dport 443 drop" in script


def test_apply_raises_on_nft_failure() -> None:
    fake = FakeNft(fail_on="add element")
    blocker = NftablesBlocker(runner=fake)
    with pytest.raises(BlockerError, match="failed to apply bans"):
        blocker.apply([("198.51.100.10", 60)])


def test_apply_raises_when_verification_misses_ip() -> None:
    fake = FakeNft(drop_on_verify=True)
    blocker = NftablesBlocker(runner=fake)
    with pytest.raises(BlockerError, match="verification failed"):
        blocker.apply([("198.51.100.10", 60)])


def test_remove_deletes_only_present_ips() -> None:
    fake = FakeNft()
    blocker = NftablesBlocker(runner=fake)
    blocker.apply([("198.51.100.10", 120), ("2001:db8::2", 120)])
    blocker.remove(["198.51.100.10", "198.51.100.99"])
    assert fake.ban4 == {}
    assert fake.ban6 == {"2001:db8::2": 120}


def test_flush_clears_only_stopparsers_sets() -> None:
    fake = FakeNft()
    blocker = NftablesBlocker(runner=fake)
    blocker.apply([("198.51.100.10", 120), ("2001:db8::2", 120)])
    blocker.flush()
    assert blocker.list() == []
    flush_scripts = [stdin for _, stdin in fake.commands if stdin and "flush set" in stdin]
    assert flush_scripts == ["flush set inet stopparsers ban4\nflush set inet stopparsers ban6\n"]


def test_invalid_ip_rejected() -> None:
    fake = FakeNft()
    blocker = NftablesBlocker(runner=fake)
    with pytest.raises(BlockerError, match="invalid IP"):
        blocker.apply([("not-an-ip", 60)])
