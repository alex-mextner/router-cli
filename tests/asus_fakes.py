"""A synthetic ASUSWRT router for the tests: login page (legacy or nonce-based flow), the
``asus_token`` session, ``/appGet.cgi`` hooks over the fixtures in ``tests/fixtures/asuswrt`` and
the static-DHCP form. No network, no real device.

``AsusFake`` plays the router AND the cookie-jar contract of ``HttpTransport``: the driver finds
``cookies`` on its transport; the fake puts ``asus_token`` there on a good login and answers
hooks only while that session is the live one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from http.cookiejar import Cookie, CookieJar
from pathlib import Path
from typing import Any

from router_cli._errors import RouterError
from router_cli.http import HttpRequest, check_path

ASUS = Path(__file__).parent / "fixtures" / "asuswrt"
BASE = "http://192.168.0.1"
SESSION_VALUE = "FAKE-SESSION"


def fixture(name: str) -> str:
    return (ASUS / name).read_text(encoding="utf-8")


def nvram_fixture() -> dict[str, str]:
    data: dict[str, str] = json.loads(fixture("nvram.json"))
    return data


def login_page(flow: str = "v2", **info: Any) -> str:
    """The synthetic login page with its ``login_error_info()`` values replaced."""
    text = fixture("Main_Login_v2.asp" if flow == "v2" else "Main_Login_legacy.asp")
    state = {"error_status": "", "page": "", "lock_time": 0, "error_num": 0}
    state.update(info)
    return re.sub(
        r"tryParseJSON\('.*?'\)", lambda _m: f"tryParseJSON('{json.dumps(state)}')", text, count=1
    )


def token_cookie(host: str, value: str) -> Cookie:
    return Cookie(
        version=0,
        name="asus_token",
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


class AsusFake:
    def __init__(
        self,
        *,
        flow: str = "v2",
        user: str = "admin",
        password: str = "secret",
        page_state: dict[str, Any] | None = None,
        json_login: bool = True,
        bad_status: int = 3,
    ) -> None:
        self.base_url = BASE
        self.cookies = CookieJar()
        self.flow = flow
        self.user = user
        self.password = password
        self.page_state = dict(page_state or {})
        self.json_login = json_login  # the answer carries asus_token as JSON (else only a cookie)
        self.bad_status = bad_status
        self.nvram = nvram_fixture()
        self.clients: dict[str, Any] = json.loads(fixture("clientlist.json"))
        self.uptime = "Mon, 01 Jan 2024 00:00:00 +0000(12345 secs since boot)"
        self.session: str | None = None
        self.nonces: dict[str, str] = {}
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []
        self.hooks: list[str] = []
        self.applied: list[dict[str, str]] = []
        self.logins = 0
        self.logouts = 0
        self.agents: list[str] = []
        self.dhcp_template = fixture("Advanced_DHCP_Content.asp")

    # ── the transport contract ───────────────────────────────────────────────
    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        return self._serve(path)

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        agent = dict(request.headers).get("User-Agent")
        if agent:
            self.agents.append(agent)
        path = request.path
        if request.method == "GET":
            check_path(path, allow_logout=request.kind == "logout")
            if path == "/Logout.asp":
                assert request.kind == "logout"
                self.logouts += 1
                self.session = None
                self.cookies.clear()
                return "<html></html>"
            self.gets.append(path)
            return self._serve(path)
        if path == "/get_Nonce.cgi":
            nonce = f"nonce{len(self.nonces) + 1}"
            self.nonces[(request.json_body or {})["id"]] = nonce
            return json.dumps({"nonce": nonce})
        if path == "/login.cgi" and self.flow == "legacy":
            return self._login(
                dict(request.fields).get("login_authorization")
                == base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
            )
        if path == "/login_v2.cgi" and self.flow == "v2":
            fields = dict(request.fields)
            nonce = self.nonces.pop(fields.get("id", ""), "")
            proof = hashlib.sha256(
                f"{self.user}:{nonce}:{self.password}:{fields.get('cnonce')}".encode()
            ).hexdigest()
            return self._login(bool(nonce) and fields.get("login_authorization") == proof)
        if path == "/appGet.cgi":
            return self._hook(dict(request.fields)["hook"])
        if path == "/start_apply.htm":
            assert request.kind == "write", "only a write plan may post the apply form"
            fields = dict(request.fields)
            self.applied.append(fields)
            if self.session is None:
                return "<script>top.location.href='/Main_Login.asp';</script>"
            self.nvram["dhcp_staticlist"] = (
                fields["dhcp_staticlist"].replace("<", "&#60").replace(">", "&#62")
            )
            self.nvram["dhcp_static_x"] = fields["dhcp_static_x"]
            return "<html>applied</html>"
        raise RouterError(what=f"POST {BASE}{path} answered HTTP 404", why="Not Found", how="")

    # ── the router ───────────────────────────────────────────────────────────
    def _serve(self, path: str) -> str:
        if path == "/Main_Login.asp":
            return login_page(self.flow, **self.page_state)
        if path == "/Advanced_DHCP_Content.asp":
            return self.dhcp_page() if self.authorised() else login_page(self.flow)
        raise RouterError(what=f"GET {BASE}{path} answered HTTP 404", why="Not Found", how="")

    def _login(self, right: bool) -> str:
        self.logins += 1
        if not right:
            self.page_state["error_num"] = int(self.page_state.get("error_num", 0)) + 1
            return json.dumps({"error_status": str(self.bad_status)})
        self.page_state["error_num"] = 0
        self.session = SESSION_VALUE
        host = self.base_url.split("://", 1)[1]
        self.cookies.clear()
        self.cookies.set_cookie(token_cookie(host, SESSION_VALUE))
        return json.dumps({"asus_token": SESSION_VALUE}) if self.json_login else "<html>ok</html>"

    def dhcp_page(self) -> str:
        on = self.nvram.get("dhcp_static_x") == "1"
        return self.dhcp_template.replace("__STATIC_ON__", "checked" if on else "").replace(
            "__STATIC_OFF__", "" if on else "checked"
        )

    def authorised(self) -> bool:
        return self.session is not None and any(
            c.name == "asus_token" and c.value == self.session for c in self.cookies
        )

    def expire(self) -> None:
        """The router forgets the session; the client's cookie stays."""
        self.session = None

    def _hook(self, hook: str) -> str:
        self.hooks.append(hook)
        if not self.authorised():
            return json.dumps({"error_status": "2"})
        out: dict[str, Any] = {}
        for call in hook.split(";"):
            nvram = re.fullmatch(r"nvram_get\((\w+)\)", call)
            if nvram:
                out[nvram.group(1)] = self.nvram.get(nvram.group(1), "")
            elif call == "uptime()":
                out["uptime"] = self.uptime
            elif call == "get_clientlist()":
                out.update(self.clients)
            else:
                raise AssertionError(f"unknown hook {call!r}")
        return json.dumps(out)
