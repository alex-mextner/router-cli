"""``HttpTransport`` over real HTTP (loopback): the opt-in session cookie, the extra request
headers, and a gateway that hangs up in the middle of an answer."""

from __future__ import annotations

import http.server
from collections.abc import Iterator
from http.cookiejar import CookieJar
from typing import Any

import pytest
from loopback import serving

from router_cli._errors import NetworkError
from router_cli.http import HttpRequest, HttpTransport


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_: Any) -> None:
        pass

    def reply(self, body: str, cookie: str | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/set":
            self.reply("ok", cookie="a=b; path=/")
        elif self.path == "/echo":
            self.reply(self.headers.get("Cookie", "") + "|" + self.headers.get("X-Test", ""))
        elif self.path == "/truncated":  # promises 10 bytes, sends 3, hangs up
            self.send_response(200)
            self.send_header("Content-Length", "10")
            self.end_headers()
            self.wfile.write(b"abc")
            self.close_connection = True


@pytest.fixture
def base(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    with serving(Handler, None, monkeypatch) as url:
        yield url


def test_no_cookie_is_stored_or_sent_unless_a_driver_opts_in(base: str) -> None:
    plain = HttpTransport(base)
    plain.get("/set")
    assert plain.get("/echo") == "|"  # Set-Cookie was ignored, as it always was
    jarred = HttpTransport(base, cookies=CookieJar())
    jarred.get("/set")
    assert jarred.get("/echo") == "a=b|"


def test_a_request_can_carry_extra_headers_that_are_not_shown(base: str) -> None:
    request = HttpRequest("GET", "/echo", headers=(("X-Test", "yes"),))
    assert HttpTransport(base).send(request) == "|yes"
    assert "X-Test" not in str(request.to_dict(base)) and "yes" not in str(request.to_dict(base))


def test_a_gateway_that_hangs_up_mid_answer_is_unreachable_not_a_traceback(base: str) -> None:
    with pytest.raises(NetworkError) as exc:
        HttpTransport(base).get("/truncated")
    assert exc.value.exit_code == 7 and "IncompleteRead" in exc.value.why
