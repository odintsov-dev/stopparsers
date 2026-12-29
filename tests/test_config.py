import os
from pathlib import Path

import pytest

from stopparsers.config import (
    Config,
    ConfigError,
    load_config,
    load_secrets,
    parse_config,
    parse_secrets,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_example_config_loads():
    cfg = load_config(EXAMPLES / "config.toml")
    assert cfg.timezone == "Europe/Moscow"
    assert cfg.trigger.cpu_threshold_percent == 75.0
    assert cfg.ban.ports == (80, 443)
    assert cfg.detector.filter_params


def test_example_secrets_parse():
    secrets = parse_secrets((EXAMPLES / "secrets.env.example").read_text(encoding="utf-8"))
    assert secrets.telegram_bot_token is None


def test_defaults():
    assert parse_config({}) == Config()


def test_custom_telegram_gateway():
    cfg = parse_config(
        {"telegram": {"api_base_url": "https://tg.example.net/proxy", "http_proxy": ""}}
    )
    assert cfg.telegram.api_base_url == "https://tg.example.net/proxy"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"unknown": 1}, "unknown key"),
        ({"trigger": {"cpu_treshold_percent": 80}}, r"\[trigger\] unknown key"),
        ({"trigger": {"cpu_threshold_percent": "75"}}, "expected a number"),
        ({"trigger": {"cpu_threshold_percent": 150}}, "between 0 and 100"),
        ({"trigger": {"duration_minutes": True}}, "expected an integer"),
        ({"timezone": "Mars/Base"}, "unknown time zone"),
        ({"language": "de"}, "'ru' or 'en'"),
        ({"detector": {"filter_params": ["("]}}, "invalid regular expression"),
        ({"detector": {"filter_params": [], "filter_paths": []}}, "must not be empty"),
        ({"ban": {"ports": [0]}}, "ports"),
        ({"whitelist": {"networks": ["300.1.1.1"]}}, "whitelist.networks"),
        ({"telegram": {"api_base_url": "api.telegram.org"}}, "http"),
        ({"telegram": {"url_template": "{base}/{method}"}}, "token"),
        ({"ai": {"extra_headers": {"X": 1}}}, "expected a string"),
        ({"ai": {"timeout_seconds": 0}}, "timeout_seconds"),
        ({"ai": {"max_tokens": 0}}, "max_tokens"),
    ],
)
def test_invalid_config(data, message):
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_load_errors(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("site_name = ")
    with pytest.raises(ConfigError, match=r"bad\.toml"):
        load_config(bad)


def test_secrets_parsing_and_masking():
    secrets = parse_secrets(
        "# comment\nTELEGRAM_BOT_TOKEN='123:abc'\nTELEGRAM_ADMIN_USER_ID=42\n"
        "TELEGRAM_CHAT_ID=-100500\nAI_API_KEY=\n"
    )
    assert secrets.telegram_bot_token == "123:abc"
    assert secrets.telegram_admin_user_id == 42
    assert secrets.telegram_chat_id == -100500
    assert secrets.ai_api_key is None
    assert "123:abc" not in repr(secrets)


@pytest.mark.parametrize("text", ["NOPE=1", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID=abc"])
def test_bad_secrets(text):
    with pytest.raises(ConfigError):
        parse_secrets(text)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_secrets_permissions(tmp_path):
    path = tmp_path / "secrets.env"
    path.write_text("TELEGRAM_BOT_TOKEN=x\n")
    path.chmod(0o644)
    with pytest.raises(ConfigError, match="0600"):
        load_secrets(path)
    path.chmod(0o600)
    assert load_secrets(path).telegram_bot_token == "x"
