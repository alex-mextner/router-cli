"""The whole Huawei login over real HTTP on the loopback interface: token, cookie, Referer,
pages, logout — what the fake transport cannot prove about urllib and the cookie jar."""

from __future__ import annotations

import base64
import http.server
import io
import json
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fakelan import FakeLan
from helpers import creds
from huawei_fakes import PAGES, fixture, login_page
from loopback import serving

from router_cli import cli, credentials
from router_cli._errors import NotLoggedInError
from router_cli.commands import doctor
from router_cli.drivers.huawei_hg8xxx import HuaweiHG8xxx
from router_cli.http import HttpTransport

SID = "fedcba9876543210fedcba9876543210"


class State:
    """What the loopback gateway remembers and saw."""

    def __init__(self) -> None:
        self.sid: str | None = None
        self.token: str | None = None
        self.bad = 0
        self.seen: list[tuple[str, str, dict[str, str], dict[str, str]]] = []
        self.password = "secret"


class Gateway(http.server.BaseHTTPRequestHandler):
    """Just enough of a Huawei ONT's web server: login page, token, login, pages, logout."""

    def log_message(self, *_: Any) -> None:
        pass

    @property
    def state(self) -> State:
        state: State = self.server.state  # type: ignore[attr-defined]
        return state

    def reply(self, body: str, code: int = 200, cookie: str | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def authorised(self) -> bool:
        cookie = self.headers.get("Cookie", "")
        return self.state.sid is not None and f"sid={self.state.sid}" in cookie

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        self.state.seen.append(("GET", self.path, dict(self.headers.items()), {}))
        if path == "/":
            self.reply(login_page(LoginTimes=str(self.state.bad)))
        elif not self.authorised():
            self.reply("", 403)
        elif path in PAGES:
            self.reply(fixture(PAGES[path]))
        else:
            self.reply("", 404)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        fields = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode(), True))
        path = self.path.split("?")[0]
        state = self.state
        state.seen.append(("POST", self.path, dict(self.headers.items()), fields))
        if path == "/asp/GetRandCount.asp":
            state.token = "tok-1"
            self.reply("\ufeff" + state.token)
        elif path == "/login.cgi":
            good = (
                fields.get("PassWord") == base64.b64encode(state.password.encode()).decode()
                and fields.get("x.X_HW_Token") == state.token
                and "body:Language:english:id=-1" in self.headers.get("Cookie", "")
            )
            if good:
                state.sid = SID
                state.bad = 0
                cookie = f"Cookie=sid={SID}:Language:english:id=1;path=/;HttpOnly"
                self.reply("<script>location.replace('/index.asp')</script>", cookie=cookie)
                return
            state.bad += 1
            self.reply(login_page(LoginTimes=str(state.bad)))
        elif path == "/html/ssmp/common/GetRandToken.asp":
            self.reply("\ufeffsession-token")
        elif path == "/logout.cgi":
            if self.authorised() and fields.get("x.X_HW_Token") == "session-token":
                state.sid = None
            self.reply("")
        elif not self.authorised():
            self.reply("", 403)
        elif path in PAGES:
            self.reply(fixture(PAGES[path]))
        else:
            self.reply("", 404)


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[str, State]]:
    state = State()
    with serving(Gateway, state, monkeypatch) as base:
        yield base, state


def test_the_whole_session_over_real_http(gateway: tuple[str, State]) -> None:
    base, state = gateway
    driver = HuaweiHG8xxx(HttpTransport(base), creds("root", "secret"))
    status = driver.status()
    assert status.router.model == "HG8145X6-6Te" and status.wan is not None
    assert len(driver.devices()) == 4
    assert driver.end_session() is True and state.sid is None

    methods = [(m, p.split("?")[0]) for m, p, _, _ in state.seen]
    assert methods[:3] == [("GET", "/"), ("POST", "/asp/GetRandCount.asp"), ("POST", "/login.cgi")]
    assert methods[-2:] == [
        ("POST", "/html/ssmp/common/GetRandToken.asp"),
        ("POST", "/logout.cgi"),
    ]
    by_path = {p.split("?")[0]: (h, f) for _, p, h, f in state.seen}
    # the token request carries no cookie; the login carries the one the page's script sets
    token_headers = next(h for m, p, h, _ in state.seen if p == "/asp/GetRandCount.asp")
    assert "Cookie" not in token_headers
    login_headers, login_fields = by_path["/login.cgi"]
    assert login_headers["Cookie"] == "Cookie=body:Language:english:id=-1"
    assert login_fields == {
        "UserName": "root",
        "PassWord": base64.b64encode(b"secret").decode(),
        "Language": "english",
        "x.X_HW_Token": "tok-1",  # the BOM in front of the token did not reach the form
    }
    assert login_headers["Referer"] == base + "/"
    # every later request carries the session cookie the login's answer set
    after_login = [h for m, p, h, _ in state.seen[3:]]
    assert after_login and all(f"sid={SID}" in h["Cookie"] for h in after_login)
    _, logout_fields = by_path["/logout.cgi"]
    assert logout_fields == {"x.X_HW_Token": "session-token"}


def test_a_rejected_login_opens_nothing(gateway: tuple[str, State]) -> None:
    base, state = gateway
    state.password = "other"
    driver = HuaweiHG8xxx(HttpTransport(base), creds("root", "secret"))
    with pytest.raises(NotLoggedInError) as exc:
        driver.status()
    assert "1 of 3 bad attempts" in exc.value.why
    assert driver.end_session() is False
    assert sum(1 for m, p, _, _ in state.seen if p == "/login.cgi") == 1  # tried once


def test_a_session_the_gateway_dropped_is_replaced(gateway: tuple[str, State]) -> None:
    base, state = gateway
    driver = HuaweiHG8xxx(HttpTransport(base), creds("root", "secret"))
    driver.info()
    state.sid = None  # the gateway forgot the session; its pages answer HTTP 403
    assert driver.info().model == "HG8145X6-6Te"
    assert sum(1 for m, p, _, _ in state.seen if p == "/login.cgi") == 2


def test_the_owners_sequence_over_real_http(
    gateway: tuple[str, State],
    fakelan: FakeLan,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """login, doctor, status, uptime: the commands the owner is told to run, through urllib and
    the cookie jar against the loopback gateway; credentials.json is the only link between them."""
    base, state = gateway
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    mac = "02:00:00:00:01:01"
    # the loopback server plays the ONT: its address answers ARP as `mac`, HTTP goes over urllib
    fakelan.add("127.0.0.1", mac, HttpTransport(base))

    def run(*argv: str) -> dict[str, Any]:
        assert cli.main([*argv, "--host", base, "--json"]) == 0, argv
        return json.loads(capsys.readouterr().out)  # type: ignore[no-any-return]

    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    login = run("login", "--driver", "huawei_hg8xxx", "--user", "root", "--password-stdin")
    assert (login["host"], login["driver"], login["mac"]) == ("127.0.0.1", "huawei_hg8xxx", mac)
    assert oct((tmp_path / "_private" / "config" / "credentials.json").stat().st_mode & 0o777) == (
        "0o600"
    )
    saved = credentials.entry(mac)
    assert saved is not None and (saved.driver, saved.username) == ("huawei_hg8xxx", "root")
    assert state.sid is None  # the login that proved the password was closed again

    report = run("doctor")
    assert report["ok"] is True
    status = run("status")
    assert status["router"]["model"] == "HG8145X6-6Te" and status["uptime_s"] == 93784
    assert status["extra"]["optical"]["rx_dbm"] == -21.48
    reading = run("uptime", "--record")
    assert (reading["uptime_s"], reading["recorded"]) == (93784, True)

    posts = [p.split("?")[0] for m, p, _, _ in state.seen if m == "POST"]
    assert set(posts) <= {
        "/asp/GetRandCount.asp",
        "/login.cgi",
        "/html/ssmp/common/GetRandToken.asp",
        "/logout.cgi",
        "/html/bbsp/common/getwanlist.asp",
        "/html/amp/wlaninfo/getassociateddeviceinfo.asp",
    }
    assert posts.count("/login.cgi") == posts.count("/logout.cgi") == 4  # every one closed again
    assert state.sid is None
