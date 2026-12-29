import ipaddress

import pytest

from stopparsers.whitelist import (
    REASON_SERVER,
    REASON_SPECIAL,
    REASON_WHITELIST,
    Whitelist,
    local_addresses,
    parse_ip,
)


def test_parse_ip():
    assert parse_ip(" 203.0.113.5 ") == ipaddress.ip_address("203.0.113.5")
    assert parse_ip("::ffff:203.0.113.5") == ipaddress.ip_address("203.0.113.5")
    assert parse_ip("2001:DB8::1") == ipaddress.ip_address("2001:db8::1")
    assert parse_ip("example.com") is None


@pytest.mark.parametrize(
    ("ip", "reason"),
    [
        ("198.51.100.1", REASON_SERVER),
        ("203.0.113.77", REASON_WHITELIST),
        ("2001:db8:1::5", REASON_WHITELIST),
        ("127.0.0.1", REASON_SPECIAL),
        ("10.1.2.3", REASON_SPECIAL),
        ("192.168.1.1", REASON_SPECIAL),
        ("::1", REASON_SPECIAL),
        ("fe80::1", REASON_SPECIAL),
        ("192.0.2.10", None),
        ("2001:db8:2::5", None),
    ],
)
def test_reasons(ip, reason):
    wl = Whitelist(["203.0.113.0/24", "2001:db8:1::/48"], {ipaddress.ip_address("198.51.100.1")})
    assert wl.reason(parse_ip(ip)) == reason


def test_local_addresses_from_proc(tmp_path):
    net = tmp_path / "net"
    net.mkdir()
    (net / "fib_trie").write_text(
        "Main:\n"
        "  +-- 0.0.0.0/0 3 0 5\n"
        "     |-- 198.51.100.20\n"
        "        /32 host LOCAL\n"
        "     |-- 198.51.100.255\n"
        "        /32 link BROADCAST\n"
    )
    (net / "if_inet6").write_text("20010db8000000000000000000000020 02 40 00 80 eth0\n")
    assert local_addresses(tmp_path) == {
        ipaddress.ip_address("198.51.100.20"),
        ipaddress.ip_address("2001:db8::20"),
    }
    assert local_addresses(tmp_path / "missing") == set()
