import gzip
from zoneinfo import ZoneInfo

import pytest

from stopparsers.asn import AsnDatabase, AsnError, AsnInfo, load_asn_database
from stopparsers.check import run_checks
from stopparsers.detector import Analysis, Candidate
from stopparsers.logreader import WindowReport
from stopparsers.report import render_text, to_json

from .conftest import BASE_TS


def test_iptoasn_tsv_and_gz(tmp_path):
    content = "\n".join(
        [
            "# comment",
            "192.0.2.0\t192.0.2.255\t0\tNone\tNot routed",
            "198.51.100.0\t198.51.100.127\t64496\tUS\tExample Transit",
            "198.51.100.128\t198.51.100.255\t64497\tNone\tExample Hosting",
            "2001:db8::\t2001:db8:0:ffff::\t64500\tDE\tExample IPv6 ISP",
            "",
        ]
    )
    gz_path = tmp_path / "ip2asn-combined.tsv.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
        fh.write(content)

    db = AsnDatabase.load(gz_path)
    assert len(db) == 3
    assert db.lookup("192.0.2.10") is None
    assert db.lookup("198.51.100.5") == AsnInfo(64496, "Example Transit", "US")
    assert db.lookup("198.51.100.200") == AsnInfo(64497, "Example Hosting", "")
    assert db.lookup("2001:db8::42") == AsnInfo(64500, "Example IPv6 ISP", "DE")
    # IPv4-mapped IPv6 address resolves against IPv4 table
    assert db.lookup("::ffff:198.51.100.5") == AsnInfo(64496, "Example Transit", "US")
    assert db.lookup("not-an-ip") is None


def test_cidr_csv_and_nested_longest_match(tmp_path):
    csv_path = tmp_path / "asn.csv"
    csv_path.write_text(
        "\n".join(
            [
                "network,autonomous_system_number,autonomous_system_organization,country",
                "203.0.113.0/24,AS64496,Broad Net,US",
                "203.0.113.64/26,64498,Specific Subnet,NL",
                "2001:db8:1::/48,64501,V6 Net",
                "bad-line,abc,ignored",
            ]
        ),
        encoding="utf-8",
    )
    db = AsnDatabase.load(csv_path)
    assert db.lookup("203.0.113.10") == AsnInfo(64496, "Broad Net", "US")
    assert db.lookup("203.0.113.70") == AsnInfo(64498, "Specific Subnet", "NL")
    assert db.lookup("2001:db8:1::1") == AsnInfo(64501, "V6 Net", "")


def test_summarize_ranking_and_missing_files(tmp_path):
    tsv = tmp_path / "asn.tsv"
    tsv.write_text(
        "192.0.2.0\t192.0.2.255\t64496\tUS\tAlpha\n198.51.100.0\t198.51.100.255\t64497\tDE\tBeta\n",
        encoding="utf-8",
    )
    db = AsnDatabase.load(tsv)
    summary = db.summarize(["198.51.100.1", "198.51.100.2", "192.0.2.1", "203.0.113.1"])
    assert summary == [
        (AsnInfo(64497, "Beta", "DE"), 2),
        (AsnInfo(64496, "Alpha", "US"), 1),
    ]

    with pytest.raises(AsnError, match="not found"):
        AsnDatabase.load(tmp_path / "missing.tsv")
    assert load_asn_database("") is None
    assert load_asn_database(tmp_path / "missing.tsv") is None


def test_report_includes_asn_when_provided(tmp_path):
    tsv = tmp_path / "asn.tsv"
    tsv.write_text("198.51.100.0\t198.51.100.255\t64496\tUS\tExample ISP\n", encoding="utf-8")
    db = AsnDatabase.load(tsv)
    analysis = Analysis(
        start=BASE_TS,
        end=BASE_TS + 900,
        requests=10,
        filter_requests=6,
        filter_2xx=6,
        ips_total=1,
        ips_with_filters=1,
        candidates=[
            Candidate(
                ip="198.51.100.7",
                filter_requests=6,
                combos=3,
                multi_value=1,
                s2xx=6,
                s3xx=0,
                blocked=0,
                s5xx=0,
                static=0,
                total=10,
                user_agent="TestBot/1.0",
                first_ts=BASE_TS,
                last_ts=BASE_TS + 10,
            )
        ],
    )
    window = WindowReport(files=["access.log"], bytes_read=1024, lines_in_window=10)

    text_no_asn = render_text(analysis, window, site="example.com", tz=ZoneInfo("UTC"))
    assert "ASN" not in text_no_asn
    json_no_asn = to_json(analysis, window)
    assert "top_asns" not in json_no_asn
    assert "asn" not in json_no_asn["candidates"][0]

    text_ru = render_text(analysis, window, site="example.com", tz=ZoneInfo("UTC"), asn_db=db)
    assert "Частые ASN кандидатов:" in text_ru
    assert "AS64496 Example ISP (US)" in text_ru

    text_en = render_text(
        analysis, window, site="example.com", tz=ZoneInfo("UTC"), language="en", asn_db=db
    )
    assert "Common candidate ASNs:" in text_en

    json_with_asn = to_json(analysis, window, asn_db=db)
    assert json_with_asn["candidates"][0]["asn"] == {
        "asn": 64496,
        "org": "Example ISP",
        "country": "US",
    }
    assert json_with_asn["top_asns"] == [
        {"asn": 64496, "org": "Example ISP", "country": "US", "count": 1}
    ]


def test_check_reports_asn_db_status(tmp_path):
    tsv = tmp_path / "asn.tsv"
    tsv.write_text("198.51.100.0\t198.51.100.255\t64496\tUS\tExample ISP\n", encoding="utf-8")
    cfg_path = tmp_path / "config.toml"
    log_path = tmp_path / "access.log"
    log_path.write_text("", encoding="utf-8")
    cfg_path.write_text(
        f'[logs]\naccess_log = "{log_path.as_posix()}"\n'
        f'[storage]\npath = "{(tmp_path / "state.db").as_posix()}"\n'
        f'[asn]\ndb_path = "{tsv.as_posix()}"\n',
        encoding="utf-8",
    )
    items = run_checks(cfg_path, tmp_path / "missing.env", skip_network=True, which=lambda _: None)
    asn_items = [i for i in items if i.name == "asn_db"]
    assert len(asn_items) == 1
    assert asn_items[0].status == "ok"
    assert "1 ranges" in asn_items[0].detail

    cfg_path.write_text(
        f'[logs]\naccess_log = "{log_path.as_posix()}"\n'
        f'[storage]\npath = "{(tmp_path / "state.db").as_posix()}"\n'
        f'[asn]\ndb_path = "{(tmp_path / "nope.tsv").as_posix()}"\n',
        encoding="utf-8",
    )
    items_missing = run_checks(
        cfg_path, tmp_path / "missing.env", skip_network=True, which=lambda _: None
    )
    asn_missing = [i for i in items_missing if i.name == "asn_db"]
    assert len(asn_missing) == 1
    assert asn_missing[0].status == "warn"
