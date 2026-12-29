"""Loading and validation of config.toml and secrets.env."""

import dataclasses
import ipaddress
import os
import re
import stat
import tomllib
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_CONFIG_PATH = Path("/etc/stopparsers/config.toml")
DEFAULT_SECRETS_PATH = Path("/etc/stopparsers/secrets.env")

DEFAULT_FILTER_PARAMS = (
    r"^filter_",
    r"^query_type_",
    r"^min_price$",
    r"^max_price$",
    r"^rating_filter$",
    r"^swoof$",
    r"^yith_wcan$",
    r"^jsf$",
    r"^wpf_",
)
DEFAULT_IGNORE_PATHS = (
    r"^/wp-admin/",
    r"^/wp-json/",
    r"^/wp-login\.php",
    r"^/wp-cron\.php",
    r"^/xmlrpc\.php",
    r"/admin-ajax\.php",
    r"^/(cart|checkout|my-account)/",
)
DEFAULT_IGNORE_PARAMS = (r"^wc-ajax$", r"^rest_route$")
DEFAULT_STATIC_EXTENSIONS = (
    "css",
    "js",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
    "avif",
    "svg",
    "ico",
    "woff",
    "woff2",
    "ttf",
)


class ConfigError(Exception):
    """Invalid or unreadable configuration."""


@dataclass(frozen=True, slots=True)
class TriggerConfig:
    cpu_threshold_percent: float = 75.0
    duration_minutes: int = 15
    recover_below_percent: float = 65.0
    recover_minutes: int = 5


@dataclass(frozen=True, slots=True)
class LogsConfig:
    access_log: str = "/var/log/nginx/access.log"
    format: str = "combined"
    max_bytes_per_scan: int = 500_000_000


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    filter_params: tuple[str, ...] = DEFAULT_FILTER_PARAMS
    filter_paths: tuple[str, ...] = ()
    ignore_paths: tuple[str, ...] = DEFAULT_IGNORE_PATHS
    ignore_params: tuple[str, ...] = DEFAULT_IGNORE_PARAMS
    methods: tuple[str, ...] = ("GET", "HEAD")
    static_extensions: tuple[str, ...] = DEFAULT_STATIC_EXTENSIONS
    min_filter_requests: int = 3
    min_distinct_combos: int = 2
    require_success: bool = True


@dataclass(frozen=True, slots=True)
class BanConfig:
    duration_days: int = 7
    ports: tuple[int, ...] = (80, 443)
    max_per_batch: int = 5000


@dataclass(frozen=True, slots=True)
class WhitelistConfig:
    networks: tuple[str, ...] = ()
    verify_search_bots: bool = True


@dataclass(frozen=True, slots=True)
class TelegramConfig:
    api_base_url: str = "https://api.telegram.org"
    url_template: str = "{base}/bot{token}/{method}"
    http_proxy: str = ""
    verify_tls: bool = True
    timeout_seconds: int = 35
    decision_timeout_minutes: int = 30
    ip_page_size: int = 30


@dataclass(frozen=True, slots=True)
class AIConfig:
    enabled: bool = False
    base_url: str = "https://openrouter.ai/api/v1"
    model: str = "openai/gpt-4o-mini"
    http_proxy: str = ""
    timeout_seconds: int = 20
    max_tokens: int = 300
    send_raw_ips: bool = False
    extra_headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AsnConfig:
    db_path: str = ""


@dataclass(frozen=True, slots=True)
class StorageConfig:
    path: str = "/var/lib/stopparsers/state.db"
    retention_days: int = 30


@dataclass(frozen=True, slots=True)
class Config:
    site_name: str = "example.com"
    timezone: str = "UTC"
    language: str = "ru"
    trigger: TriggerConfig = field(default_factory=TriggerConfig)
    logs: LogsConfig = field(default_factory=LogsConfig)
    detector: DetectorConfig = field(default_factory=DetectorConfig)
    ban: BanConfig = field(default_factory=BanConfig)
    whitelist: WhitelistConfig = field(default_factory=WhitelistConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    ai: AIConfig = field(default_factory=AIConfig)
    asn: AsnConfig = field(default_factory=AsnConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)


@dataclass(frozen=True, slots=True)
class Secrets:
    telegram_bot_token: str | None = field(default=None, repr=False)
    telegram_admin_user_id: int | None = None
    telegram_chat_id: int | None = None
    ai_api_key: str | None = field(default=None, repr=False)


def _coerce(value: Any, tp: Any, where: str) -> Any:
    origin = typing.get_origin(tp)
    if dataclasses.is_dataclass(tp):
        if not isinstance(value, dict):
            raise ConfigError(f"{where}: expected a table")
        return _build(tp, value, where)
    if tp is bool:
        if not isinstance(value, bool):
            raise ConfigError(f"{where}: expected true/false")
        return value
    if tp is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{where}: expected an integer")
        return value
    if tp is float:
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ConfigError(f"{where}: expected a number")
        return float(value)
    if tp is str:
        if not isinstance(value, str):
            raise ConfigError(f"{where}: expected a string")
        return value
    if origin is tuple:
        if not isinstance(value, list):
            raise ConfigError(f"{where}: expected a list")
        elem = typing.get_args(tp)[0]
        return tuple(_coerce(v, elem, f"{where}[{i}]") for i, v in enumerate(value))
    if origin is dict:
        if not isinstance(value, dict):
            raise ConfigError(f"{where}: expected a table")
        return {str(k): _coerce(v, str, f"{where}.{k}") for k, v in value.items()}
    raise ConfigError(f"{where}: unsupported type {tp!r}")


def _build[T](cls: type[T], data: dict[str, Any], section: str) -> T:
    hints = typing.get_type_hints(cls)
    known = {f.name for f in dataclasses.fields(cls)}  # type: ignore[arg-type]
    unknown = sorted(set(data) - known)
    if unknown:
        prefix = f"[{section}] " if section else ""
        raise ConfigError(f"{prefix}unknown key(s): {', '.join(unknown)}")
    kwargs = {}
    for name, value in data.items():
        where = f"{section}.{name}" if section else name
        kwargs[name] = _coerce(value, hints[name], where)
    return cls(**kwargs)


def _check_regexes(patterns: tuple[str, ...], where: str) -> None:
    for i, pattern in enumerate(patterns):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}[{i}]: invalid regular expression: {exc}") from exc


def _check_url(url: str, where: str, allow_empty: bool = False) -> None:
    if allow_empty and not url:
        return
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"{where}: expected an http(s) URL")


def validate(cfg: Config) -> None:
    t = cfg.trigger
    if not 0 < t.cpu_threshold_percent < 100:
        raise ConfigError("trigger.cpu_threshold_percent: must be between 0 and 100")
    if not 0 < t.recover_below_percent <= t.cpu_threshold_percent:
        raise ConfigError("trigger.recover_below_percent: must be > 0 and <= cpu_threshold_percent")
    if t.duration_minutes < 1 or t.recover_minutes < 1:
        raise ConfigError("trigger: duration_minutes and recover_minutes must be >= 1")
    try:
        ZoneInfo(cfg.timezone)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"timezone: unknown time zone {cfg.timezone!r}") from exc
    if cfg.language not in ("ru", "en"):
        raise ConfigError("language: must be 'ru' or 'en'")
    if cfg.logs.max_bytes_per_scan < 1:
        raise ConfigError("logs.max_bytes_per_scan: must be positive")

    d = cfg.detector
    _check_regexes(d.filter_params, "detector.filter_params")
    _check_regexes(d.filter_paths, "detector.filter_paths")
    _check_regexes(d.ignore_paths, "detector.ignore_paths")
    _check_regexes(d.ignore_params, "detector.ignore_params")
    if not d.filter_params and not d.filter_paths:
        raise ConfigError("detector: filter_params or filter_paths must not be empty")
    if d.min_filter_requests < 1 or d.min_distinct_combos < 1:
        raise ConfigError("detector: min_filter_requests and min_distinct_combos must be >= 1")

    b = cfg.ban
    if not 1 <= b.duration_days <= 365:
        raise ConfigError("ban.duration_days: must be between 1 and 365")
    if not b.ports or any(not 1 <= p <= 65535 for p in b.ports):
        raise ConfigError("ban.ports: must be a non-empty list of ports 1-65535")
    if b.max_per_batch < 1:
        raise ConfigError("ban.max_per_batch: must be >= 1")

    for i, net in enumerate(cfg.whitelist.networks):
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError as exc:
            raise ConfigError(f"whitelist.networks[{i}]: {exc}") from exc

    tg = cfg.telegram
    _check_url(tg.api_base_url, "telegram.api_base_url")
    _check_url(tg.http_proxy, "telegram.http_proxy", allow_empty=True)
    for placeholder in ("{base}", "{token}", "{method}"):
        if placeholder not in tg.url_template:
            raise ConfigError(f"telegram.url_template: must contain {placeholder}")
    if tg.timeout_seconds < 5 or tg.decision_timeout_minutes < 1 or tg.ip_page_size < 1:
        raise ConfigError("telegram: timeouts and ip_page_size must be positive")

    ai = cfg.ai
    _check_url(ai.base_url, "ai.base_url")
    _check_url(ai.http_proxy, "ai.http_proxy", allow_empty=True)
    if ai.timeout_seconds < 1 or ai.max_tokens < 1:
        raise ConfigError("ai: timeout_seconds and max_tokens must be >= 1")
    if ai.enabled and not ai.model:
        raise ConfigError("ai.model: required when ai.enabled = true")

    if cfg.storage.retention_days < 1:
        raise ConfigError("storage.retention_days: must be >= 1")


def parse_config(data: dict[str, Any]) -> Config:
    cfg = _build(Config, data, "")
    validate(cfg)
    return cfg


def load_config(path: Path | str) -> Config:
    path = Path(path)
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse_config(data)


_SECRET_KEYS = {
    "TELEGRAM_BOT_TOKEN": ("telegram_bot_token", str),
    "TELEGRAM_ADMIN_USER_ID": ("telegram_admin_user_id", int),
    "TELEGRAM_CHAT_ID": ("telegram_chat_id", int),
    "AI_API_KEY": ("ai_api_key", str),
}


def parse_secrets(text: str) -> Secrets:
    values: dict[str, Any] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep:
            raise ConfigError(f"secrets line {lineno}: expected KEY=VALUE")
        if key not in _SECRET_KEYS:
            raise ConfigError(f"secrets line {lineno}: unknown key {key}")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not value:
            continue
        name, kind = _SECRET_KEYS[key]
        if kind is int:
            try:
                values[name] = int(value)
            except ValueError as exc:
                raise ConfigError(f"secrets line {lineno}: {key} must be a number") from exc
        else:
            values[name] = value
    return Secrets(**values)


def load_secrets(path: Path | str) -> Secrets:
    path = Path(path)
    try:
        st = path.stat()
    except FileNotFoundError as exc:
        raise ConfigError(f"secrets file not found: {path}") from exc
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(f"{path}: permissions must be 0600")
    return parse_secrets(path.read_text(encoding="utf-8"))
