"""The Keenetic login over REAL HTTP on 127.0.0.1: the 401's headers reach the driver, the
router-named session cookie rides in the transport's jar, and a read is refused without it.
This is what the fake transport cannot show (``HttpStatusError`` carrying response headers,
cookies set by an error response)."""

from __future__ import annotations

import hashlib
import http.server
import json
from dataclasses import dataclass, field

import pytest
from keenetic_fakes import CHALLENGE, REALM, fixture
from loopback import serving

from router_cli._errors import NotLoggedInError
from router_cli.drivers import detect
from router_cli.drivers.keenetic import Keenetic
from router_cli.http import HttpStatusError, HttpTransport

COOKIE = "NDMSSESS7q"  # the router picks the cookie name; nothing may hard-code one


@dataclass
class State:
    password: str = "secret"
    sid: str = "s-1234"
    logins: int = 0
    authenticated: bool = False
    seen: list[str] = field(default_factory=list)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_: object) -> None:
        pass

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined, no-any-return]

    def _has_cookie(self) -> bool:
        return f"{COOKIE}={self.state.sid}" in (self.headers.get("Cookie") or "")

    def _authed(self) -> bool:
        return self._has_cookie() and self.state.authenticated

    def _send(self, code: int, body: str = "", headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self.state.seen.append(f"GET {self.path}")
        if self.path == "/auth":
            if self._authed():
                return self._send(200, "{}")
            return self._send(
                401,
                headers={
                    "X-NDM-Realm": REALM,
                    "X-NDM-Challenge": CHALLENGE,
                    "WWW-Authenticate": f'x-ndw2-interactive realm="{REALM}"',
                    "Set-Cookie": f"{COOKIE}={self.state.sid}; Max-Age=300; HttpOnly",
                },
            )
        if not self._authed():
            return self._send(401)
        if self.path == "/rci/show/system":
            return self._send(200, fixture("system.json"))
        if self.path == "/rci/show/version":
            return self._send(200, fixture("version.json"))
        return self._send(404)

    def do_POST(self) -> None:
        self.state.seen.append(f"POST {self.path}")
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert self.headers["Content-Type"] == "application/json"
        md5 = hashlib.md5(
            f"admin:{REALM}:{self.state.password}".encode(), usedforsecurity=False
        ).hexdigest()
        key = hashlib.sha256((CHALLENGE + md5).encode()).hexdigest()
        self.state.logins += 1
        if (
            self.path == "/auth"
            and self._has_cookie()
            and body == {"login": "admin", "password": key}
        ):
            self.state.authenticated = True
            return self._send(200, "{}")
        return self._send(401)


def test_login_and_read_over_real_http(monkeypatch: pytest.MonkeyPatch) -> None:
    state = State()
    with serving(Handler, state, monkeypatch) as base:
        driver = Keenetic(HttpTransport(base, timeout=5), lambda: ("admin", "secret"))
        assert driver.uptime_s() == 123456
        assert state.logins == 1
        assert state.seen.count("GET /rci/show/system") == 2  # refused once, then served


def test_a_wrong_password_over_real_http(monkeypatch: pytest.MonkeyPatch) -> None:
    state = State(password="other")
    with serving(Handler, state, monkeypatch) as base:
        driver = Keenetic(HttpTransport(base, timeout=5), None)
        with pytest.raises(NotLoggedInError):
            driver.login("admin", "secret")
        assert state.logins == 1


def test_http_status_error_carries_the_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    with serving(Handler, State(), monkeypatch) as base:
        with pytest.raises(HttpStatusError) as exc:
            HttpTransport(base, timeout=5).get("/auth")
        assert exc.value.status == 401
        assert exc.value.header("X-NDM-Realm") == REALM
        assert exc.value.header("x-ndm-challenge") == CHALLENGE
        assert exc.value.header_all("nope") == []


def test_detect_over_real_http(monkeypatch: pytest.MonkeyPatch) -> None:
    state = State()
    with serving(Handler, state, monkeypatch) as base:
        assert detect(HttpTransport(base, timeout=5)) == ("keenetic", REALM)
        assert "GET /auth" in state.seen
        assert not [line for line in state.seen if line.startswith("POST")]  # GET-only
