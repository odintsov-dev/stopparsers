"""Tests for stopparsers.http."""

import io
import urllib.error
from email.message import Message

import pytest

from stopparsers.http import HttpClient, HttpError, mask_secrets


def test_mask_secrets_redacts_bot_token_and_explicit_secrets() -> None:
    text = "GET https://api.telegram.org/bot123456:ABC-DEF/getUpdates key=secret_key_val"
    masked = mask_secrets(text, ["secret_key_val", "123456:ABC-DEF"])
    assert "123456:ABC-DEF" not in masked
    assert "secret_key_val" not in masked
    assert "/bot***/getUpdates" in masked
    assert "key=***" in masked


def test_http_client_rejects_invalid_scheme() -> None:
    client = HttpClient(timeout=5.0)
    with pytest.raises(HttpError, match="Invalid HTTP URL"):
        client.get_json("file:///etc/passwd")


def test_http_client_masks_token_on_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = HttpClient(timeout=5.0, secrets=("999:SECRET",))

    def fake_open(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url,
            401,
            "Unauthorized for /bot999:SECRET/getMe",
            Message(),
            io.BytesIO(b'{"description":"bad token 999:SECRET"}'),
        )

    monkeypatch.setattr(client._opener, "open", fake_open)
    with pytest.raises(HttpError) as exc_info:
        client.get_json("https://api.telegram.org/bot999:SECRET/getMe")

    assert exc_info.value.status == 401
    assert "999:SECRET" not in str(exc_info.value)
    assert "999:SECRET" not in exc_info.value.body


def test_http_client_masks_token_on_url_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = HttpClient(timeout=5.0, secrets=("999:SECRET",))

    def fake_open(req, timeout=None):
        raise urllib.error.URLError("Failed https://gw.example.com/bot999:SECRET/sendMessage")

    monkeypatch.setattr(client._opener, "open", fake_open)
    with pytest.raises(HttpError) as exc_info:
        client.post_json("https://gw.example.com/bot999:SECRET/sendMessage", {"text": "hi"})

    assert "999:SECRET" not in str(exc_info.value)


def test_http_client_parses_json_response(monkeypatch: pytest.MonkeyPatch) -> None:
    client = HttpClient(timeout=5.0)

    class FakeResp:
        def __init__(self) -> None:
            self.status = 200
            self.headers = {"Content-Type": "application/json"}

        def read(self) -> bytes:
            return b'{"ok": true, "result": {"id": 1}}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(client._opener, "open", lambda req, timeout=None: FakeResp())
    data = client.post_json("https://example.com/api", {"a": 1})
    assert data == {"ok": True, "result": {"id": 1}}


def test_http_client_invalid_json_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = HttpClient(timeout=5.0)

    class FakeResp:
        def __init__(self) -> None:
            self.status = 200
            self.headers = {}

        def read(self) -> bytes:
            return b"not-json"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(client._opener, "open", lambda req, timeout=None: FakeResp())
    with pytest.raises(HttpError, match="Invalid JSON"):
        client.get_json("https://example.com/api")
