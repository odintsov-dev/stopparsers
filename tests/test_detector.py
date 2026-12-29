import ipaddress

from stopparsers.config import DetectorConfig
from stopparsers.detector import (
    WEAK_FEW_COMBOS,
    WEAK_FEW_REQUESTS,
    WEAK_NO_SUCCESS,
    Detector,
)
from stopparsers.logformat import LogRecord
from stopparsers.whitelist import REASON_SERVER, REASON_SPECIAL, REASON_WHITELIST, Whitelist

from .conftest import BASE_TS, UA_CHROME

START, END = BASE_TS, BASE_TS + 900


def rec(ip, target, status=200, method="GET", ts=None, ua=UA_CHROME):
    return LogRecord(ip, ts or START + 1, method, target, status, "", ua)


def analyze(records, cfg=None, whitelist=None):
    return Detector(cfg or DetectorConfig()).analyze(records, whitelist or Whitelist(), START, END)


def by_ip(items):
    return {c.ip: c for c in items}


def enumeration(ip, n=5, status=200):
    return [rec(ip, f"/product-category/tools/?filter_color=c{i}", status) for i in range(n)]


def test_filter_enumeration_is_candidate():
    a = analyze(enumeration("203.0.113.5"))
    assert [c.ip for c in a.candidates] == ["203.0.113.5"]
    c = a.candidates[0]
    assert (c.filter_requests, c.combos, c.s2xx) == (5, 5, 5)
    assert a.filter_requests == 5


def test_multi_select_values_are_normalized():
    det = Detector(DetectorConfig())
    a = det.classify("GET", "/shop/?filter_color=Red,blue&query_type_color=or")
    b = det.classify("GET", "/shop/?query_type_color=or&filter_color=blue%2Cred")
    assert a.is_filter and a.multi_value
    assert a.combo == b.combo


def test_pagination_is_not_a_new_combo():
    records = [rec("203.0.113.5", f"/shop/page/{p}/?filter_color=red") for p in range(1, 6)] + [
        rec("203.0.113.5", "/shop/?filter_color=red")
    ]
    a = analyze(records)
    assert a.weak[0].combos == 1
    assert a.weak[0].weak_reason == WEAK_FEW_COMBOS


def test_cart_checkout_ajax_post_and_static_are_ignored():
    ip = "203.0.113.5"
    records = [
        rec(ip, "/cart/?filter_color=red"),
        rec(ip, "/checkout/?filter_color=blue"),
        rec(ip, "/?wc-ajax=get_refreshed_fragments&filter_color=x"),
        rec(ip, "/wp-admin/admin-ajax.php?filter_a=1"),
        rec(ip, "/shop/?filter_color=green", method="POST"),
        rec(ip, "/wp-content/style.css?filter_color=1"),
        rec(ip, "/shop/?orderby=price"),
    ]
    a = analyze(records)
    assert a.filter_requests == 0
    assert a.candidates == a.weak == []
    assert a.ips_total == 1


def test_high_traffic_without_filters_is_not_candidate():
    records = [rec("203.0.113.5", f"/product/item-{i}/") for i in range(500)]
    a = analyze(records)
    assert a.candidates == [] and a.weak == []


def test_one_malformed_target_does_not_discard_incident_window():
    a = analyze([rec("192.0.2.1", "//[broken"), *enumeration("203.0.113.5")])
    assert a.requests == 6
    assert a.filter_requests == 5
    assert [c.ip for c in a.candidates] == ["203.0.113.5"]


def test_single_request_per_ip_rotation_is_weak():
    records = [rec(f"203.0.113.{i}", f"/shop/?filter_color=c{i}") for i in range(1, 101)]
    a = analyze(records)
    assert a.candidates == []
    assert len(a.weak) == 100
    assert {c.weak_reason for c in a.weak} == {WEAK_FEW_REQUESTS}


def test_require_success():
    a = analyze(enumeration("203.0.113.5", status=444))
    assert a.weak[0].weak_reason == WEAK_NO_SUCCESS
    assert a.filter_blocked == 5
    a = analyze(enumeration("203.0.113.5", status=444), DetectorConfig(require_success=False))
    assert [c.ip for c in a.candidates] == ["203.0.113.5"]


def test_ipv6_and_mapped_ipv4_are_merged():
    records = [
        rec("::ffff:203.0.113.5", "/shop/?filter_color=a"),
        rec("203.0.113.5", "/shop/?filter_color=b"),
        rec("203.0.113.5", "/shop/?filter_color=c"),
        *enumeration("2001:db8::5"),
    ]
    cands = by_ip(analyze(records).candidates)
    assert cands["203.0.113.5"].filter_requests == 3
    assert "2001:db8::5" in cands


def test_whitelisted_server_and_special_ips_are_excluded():
    wl = Whitelist(["198.51.100.0/24"], {ipaddress.ip_address("192.0.2.1")})
    records = [
        *enumeration("198.51.100.9"),
        *enumeration("192.0.2.1"),
        *enumeration("10.0.0.5"),
        *enumeration("203.0.113.5"),
        *enumeration("not-an-ip"),
    ]
    a = analyze(records, whitelist=wl)
    assert [c.ip for c in a.candidates] == ["203.0.113.5"]
    assert dict(a.excluded) == {
        "198.51.100.9": REASON_WHITELIST,
        "192.0.2.1": REASON_SERVER,
        "10.0.0.5": REASON_SPECIAL,
        "not-an-ip": "invalid",
    }


def test_filter_paths_and_candidate_order():
    cfg = DetectorConfig(filter_paths=(r"/filter/",))
    records = [rec("203.0.113.5", f"/catalog/filter/color-{i}/") for i in range(4)] + enumeration(
        "203.0.113.6", n=10
    )
    a = analyze(records, cfg)
    assert [c.ip for c in a.candidates] == ["203.0.113.6", "203.0.113.5"]
    assert a.top_user_agents() == [(UA_CHROME, 2)]
