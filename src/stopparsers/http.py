"""Shared stdlib HTTP client with proxy, TLS, timeout, and secret masking."""

import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

_BOT_URL_RE = re.compile(r"(/bot)([^/\s]+)(/)")


def mask_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact known secrets and Telegram bot token URL segments from text."""
    result = _BOT_URL_RE.sub(r"\1***\3", text)
    for secret in secrets:
        if secret:
            result = result.replace(secret, "***")
    return result


class HttpError(Exception):
    """HTTP transport or status error with redacted secrets."""

    def __init__(self, message: str, *, status: int | None = None, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.body = body


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    body: bytes
    headers: dict[str, str]

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HttpError("Invalid JSON in HTTP response") from exc


class HttpClient:
    """Thin wrapper over urllib.request with mandatory timeouts and secret masking."""

    def __init__(
        self,
        *,
        timeout: float = 30.0,
        http_proxy: str = "",
        verify_tls: bool = True,
        secrets: Sequence[str] = (),
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self._timeout = float(timeout)
        self._secrets = tuple(s for s in secrets if s)
        handlers: list[urllib.request.BaseHandler] = []
        if http_proxy:
            handlers.append(urllib.request.ProxyHandler({"http": http_proxy, "https": http_proxy}))
        if verify_tls:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise HttpError("Invalid HTTP URL")

        req_headers = dict(headers) if headers else {}
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json; charset=utf-8")

        req = urllib.request.Request(  # noqa: S310 - scheme validated above
            url, data=data, headers=req_headers, method=method.upper()
        )
        effective_timeout = self._timeout if timeout is None else float(timeout)
        if effective_timeout <= 0:
            raise ValueError("timeout must be positive")

        try:
            with self._opener.open(req, timeout=effective_timeout) as resp:
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(status=resp.status, body=raw, headers=resp_headers)
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except OSError:
                err_body = ""
            msg = mask_secrets(f"HTTP {exc.code}: {exc.reason}", self._secrets)
            raise HttpError(
                msg, status=exc.code, body=mask_secrets(err_body, self._secrets)
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            msg = mask_secrets(f"HTTP request failed: {exc}", self._secrets)
            raise HttpError(msg) from None

    def get_json(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        return self.request("GET", url, headers=headers, timeout=timeout).json()

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        return self.request("POST", url, headers=headers, json_body=payload, timeout=timeout).json()
