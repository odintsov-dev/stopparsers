import os
import subprocess
from pathlib import Path

from stopparsers.__main__ import main
from stopparsers.check import is_cloudflare_ip, is_local_proxy_ip, run_checks


def _write_cfg_and_secrets(tmp_path: Path, log_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "state.db"
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        f'site_name = "example.com"\n'
        f'[logs]\naccess_log = "{log_path.as_posix()}"\nformat = "combined"\n'
        f'[storage]\npath = "{db_path.as_posix()}"\n',
        encoding="utf-8",
    )
    sec = tmp_path / "secrets.env"
    sec.write_text(
        "TELEGRAM_BOT_TOKEN=123:test\nTELEGRAM_ADMIN_USER_ID=111\nTELEGRAM_CHAT_ID=222\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        sec.chmod(0o600)
    return cfg, sec


class _FakeTg:
    def get_me(self) -> dict[str, str]:
        return {"username": "stopparsers_test_bot"}


def test_check_all_ok(tmp_path: Path):
    log = tmp_path / "access.log"
    log.write_text(
        '203.0.113.10 - - [16/Dec/2026:10:50:00 +0300] "GET /shop/ HTTP/1.1" 200 100 "-" "UA"\n',
        encoding="utf-8",
    )
    cfg, sec = _write_cfg_and_secrets(tmp_path, log)
    items = run_checks(
        cfg,
        sec,
        proc=tmp_path / "no_proc",
        which=lambda _name: "/usr/sbin/nft",
        run_cmd=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout="nftables v1.0.9\n"),
        telegram_factory=lambda _c, _s: _FakeTg(),  # type: ignore[return-value]
    )
    by_name = {item.name: item for item in items}
    assert by_name["config"].status == "ok"
    assert by_name["log_format"].status == "ok"
    assert by_name["secrets"].status == "ok"
    assert by_name["storage"].status == "ok"
    assert by_name["access_log"].status == "ok"
    assert by_name["proxy_check"].status == "ok"
    assert by_name["nftables"].status == "ok"
    assert by_name["telegram"].status == "ok"
    assert "stopparsers_test_bot" in by_name["telegram"].detail


def test_check_detects_cloudflare_proxy_ips(tmp_path: Path):
    assert is_cloudflare_ip("104.16.1.1") is True
    assert is_cloudflare_ip("203.0.113.10") is False

    log = tmp_path / "access.log"
    log.write_text(
        '104.16.1.1 - - [16/Dec/2026:10:50:00 +0300] "GET /shop/ HTTP/1.1" 200 100 "-" "UA"\n'
        '172.64.0.5 - - [16/Dec/2026:10:50:01 +0300] "GET /shop/ HTTP/1.1" 200 100 "-" "UA"\n',
        encoding="utf-8",
    )
    cfg, sec = _write_cfg_and_secrets(tmp_path, log)
    items = run_checks(
        cfg,
        sec,
        skip_network=True,
        proc=tmp_path / "no_proc",
        which=lambda _name: "/usr/sbin/nft",
        run_cmd=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout="nftables v1.0.9\n"),
    )
    by_name = {item.name: item for item in items}
    assert by_name["proxy_check"].status == "fail"
    assert "Cloudflare" in by_name["proxy_check"].detail


def test_check_detects_local_reverse_proxy(tmp_path: Path):
    assert is_local_proxy_ip("127.0.0.1") is True
    log = tmp_path / "access.log"
    log.write_text(
        '127.0.0.1 - - [16/Dec/2026:10:50:00 +0300] "GET /shop/ HTTP/1.1" 200 100 "-" "UA"\n',
        encoding="utf-8",
    )
    cfg, sec = _write_cfg_and_secrets(tmp_path, log)
    items = run_checks(
        cfg,
        sec,
        skip_network=True,
        proc=tmp_path / "no_proc",
        which=lambda _name: None,
    )
    by_name = {item.name: item for item in items}
    assert by_name["proxy_check"].status == "fail"
    assert "reverse proxy" in by_name["proxy_check"].detail
    assert by_name["nftables"].status == "fail"


def test_cli_check_exit_code(tmp_path: Path, capsys):
    log = tmp_path / "access.log"
    log.write_text(
        '104.16.1.1 - - [16/Dec/2026:10:50:00 +0300] "GET /shop/ HTTP/1.1" 200 100 "-" "UA"\n',
        encoding="utf-8",
    )
    cfg, sec = _write_cfg_and_secrets(tmp_path, log)
    rc = main(["check", "--config", str(cfg), "--secrets", str(sec), "--skip-network"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "proxy_check" in out
