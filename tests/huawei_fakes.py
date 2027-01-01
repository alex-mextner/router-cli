"""A synthetic Huawei HG8145X6 for the tests: its login page, the token / login / logout flow
and the data pages under ``tests/fixtures/huawei``. No network, no real device.

``HuaweiFake`` plays the gateway AND the cookie jar contract of ``HttpTransport``: the driver
finds ``cookies`` on its transport, the fake puts the ``sid`` cookie there on a good login and
only answers authenticated pages while that cookie is in the jar (the real transport would send
it as a ``Cookie`` header).
"""

from __future__ import annotations

import base64
import re
from http.cookiejar import Cookie, CookieJar
from pathlib import Path
from typing import Any

from router_cli._errors import RouterError
from router_cli.http import HttpRequest, check_path

HUAWEI = Path(__file__).parent / "fixtures" / "huawei"
BASE = "http://192.168.0.1"
SID = "0123456789abcdef0123456789abcdef"

PAGES = {
    "/html/ssmp/deviceinfo/deviceinfo.asp": "deviceinfo.asp",
    "/html/bbsp/common/GetLanUserDevInfo.asp": "GetLanUserDevInfo.asp",
    "/html/bbsp/dhcpstatic/dhcpstatic.asp": "dhcpstatic.asp",
    "/html/bbsp/dhcpservercfg/dhcp2.asp": "dhcp2.asp",
    "/html/bbsp/dmz/dmz.asp": "dmz-empty.asp",
    "/html/bbsp/upnp/upnp.asp": "upnp-read.asp",
    "/html/amp/wlaninfo/wlaninfo.asp": "wlaninfo.asp",
    "/html/amp/wlaninfo/getassociateddeviceinfo.asp": "getassociateddeviceinfo.asp",
    "/html/amp/opticinfo/opticinfo.asp": "opticinfo.asp",
    "/html/bbsp/common/getwanlist.asp": "getwanlist.asp",
    "/html/bbsp/common/getWanDynamicData.asp": "getWanDynamicData.asp",
}


def fixture(name: str) -> str:
    return (HUAWEI / name).read_text(encoding="utf-8")


def login_page(encrypted: bool = False, **variables: str) -> str:
    """The synthetic login page with some of its ``var X = '...'`` values replaced."""
    text = fixture("login.asp")
    for name, value in variables.items():
        pattern = re.compile(rf"(\bvar {name}\s*=\s*)(['\"])((?:[^'\"\\]|\\.)*)\2")
        text, count = pattern.subn(
            lambda m, v=value: f"{m.group(1)}{m.group(2)}{v}{m.group(2)}", text
        )
        assert count == 1, f"no var {name} in the fixture"
    if encrypted:
        assert "('0' === '1')" in text
        text = text.replace("('0' === '1')", "('1' === '1')")
    return text


def session_cookie(host: str, value: str) -> Cookie:
    return Cookie(
        version=0,
        name="Cookie",
        value=value,
        port=None,
        port_specified=False,
        domain=host,
        domain_specified=False,
        domain_initial_dot=False,
        path="/",
        path_specified=True,
        secure=False,
        expires=None,
        discard=True,
        comment=None,
        comment_url=None,
        rest={},
    )


class HuaweiFake:
    """Serves the login page, hands out tokens, checks the login and the logout."""

    def __init__(
        self,
        *,
        user: str = "root",
        password: str = "secret",
        bad_attempts: int = 0,
        lock_left_s: int = 0,
        login_vars: dict[str, str] | None = None,
        encrypted: bool = False,
        answers_differently: bool = False,
    ) -> None:
        self.base_url = BASE
        self.cookies = CookieJar()
        self.user = user
        self.password = password
        self.bad_attempts = bad_attempts
        self.lock_left_s = lock_left_s
        self.login_vars = dict(login_vars or {})
        self.encrypted = encrypted
        # a firmware whose answer to a login is not the documented one: no session cookie,
        # and nothing counted as a bad attempt either
        self.answers_differently = answers_differently
        self.overrides: dict[str, str | Exception] = {}
        self.sid: str | None = None
        self.token: str | None = None
        self.logout_token: str | None = None
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []
        self.logins = 0
        self.logouts = 0
        self.token_requests = 0

    # ── the transport contract ───────────────────────────────────────────────
    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        return self._serve(path)

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        if request.method == "GET":
            check_path(request.path, allow_logout=request.kind == "logout")
            self.gets.append(request.path)
            return self._serve(request.path)
        path = request.path.split("?")[0]
        if path == "/asp/GetRandCount.asp":
            self.token_requests += 1
            self.token = f"token{self.token_requests}"
            return "\ufeff" + self.token
        if path == "/login.cgi":
            return self._login(request)
        if path == "/html/ssmp/common/GetRandToken.asp":
            self.logout_token = "session-token"
            return "\ufeff" + self.logout_token
        if path == "/logout.cgi":
            return self._logout(request)
        return self._serve(path)

    # ── the gateway ──────────────────────────────────────────────────────────
    def login_html(self) -> str:
        variables = {
            "LoginTimes": str(self.bad_attempts),
            "LockLeftTime": str(self.lock_left_s),
            **self.login_vars,
        }
        return login_page(encrypted=self.encrypted, **variables)

    def authorised(self) -> bool:
        has_cookie = any("sid=" in (c.value or "") for c in self.cookies)
        return self.sid is not None and has_cookie

    def expire(self) -> None:
        """The gateway forgets the session (the browser's cookie stays)."""
        self.sid = None

    def _serve(self, path: str) -> str:
        if path == "/":
            return self.login_html()
        key = path.split("?")[0]
        if not self.authorised():
            raise RouterError(what=f"GET {BASE}{path} answered HTTP 403", why="Forbidden", how="")
        answer: Any = self.overrides.get(key)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, str):
            return answer
        if key not in PAGES:
            raise RouterError(what=f"GET {BASE}{path} answered HTTP 404", why="Not Found", how="")
        return fixture(PAGES[key])

    def _login(self, request: HttpRequest) -> str:
        self.logins += 1
        fields = dict(request.fields)
        seeded = any((c.value or "").startswith("body:") for c in self.cookies)
        if self.lock_left_s > 0 and self.bad_attempts >= 3:
            return self.login_html()
        right = (
            fields.get("UserName") == self.user
            and fields.get("PassWord") == base64.b64encode(self.password.encode()).decode()
            and fields.get("x.X_HW_Token") == self.token
            and seeded
        )
        self.token = None  # one-time
        if right and self.answers_differently:
            return "<html>an answer nobody documented</html>"
        if not right:
            self.bad_attempts += 1
            if self.bad_attempts >= 3:
                self.lock_left_s = 60
            return self.login_html()
        self.bad_attempts = 0
        self.sid = SID
        host = self.base_url.split("://", 1)[1]
        self.cookies.clear()
        self.cookies.set_cookie(session_cookie(host, f"sid={SID}:Language:english:id=1"))
        return "<html><script>location.replace('/index.asp');</script></html>"

    def _logout(self, request: HttpRequest) -> str:
        assert request.kind == "logout", "only a logout request may name /logout.cgi"
        if not self.authorised() or dict(request.fields).get("x.X_HW_Token") != self.logout_token:
            raise RouterError(what=f"POST {BASE}{request.path} answered HTTP 403", why="", how="")
        self.logouts += 1
        self.sid = None
        self.cookies.clear()
        return ""
