"""A synthetic Keenetic for the tests: the 401 challenge of ``/auth``, the login, a session that
can run out, and the ``/rci/`` reads from ``tests/fixtures/keenetic``. No network, no device.

``KeeneticFake`` is a transport: it raises ``HttpStatusError`` (with the response headers) where
the real ``HttpTransport`` would, so the driver is exercised on the same contract. The session
lives in a flag instead of a cookie; ``test_keenetic_http`` runs the real cookie flow.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from router_cli.http import HttpRequest, HttpStatusError, check_path

KEENETIC = Path(__file__).parent / "fixtures" / "keenetic"
BASE = "http://192.168.0.1"
REALM = "Keenetic Test"
CHALLENGE = "0123456789abcdef0123456789abcdef"

READS = {
    "/rci/show/version": "version.json",
    "/rci/show/system": "system.json",
    "/rci/show/interface": "interface.json",
    "/rci/show/ip/hotspot": "hotspot.json",
    "/rci/show/ip/dhcp/bindings": "dhcp_bindings.json",
    "/rci/ip/dhcp/host": "dhcp_host.json",
    "/rci/show/associations": "associations.json",
    "/rci/show/mws/member": "mws_member.json",
}


def fixture(name: str) -> str:
    return (KEENETIC / name).read_text(encoding="utf-8")


def error(status: int, headers: tuple[tuple[str, str], ...] = ()) -> HttpStatusError:
    return HttpStatusError(what=f"HTTP {status}", why="", how="", status=status, headers=headers)


class FixedAuth:
    """A host whose ``/auth`` answers one fixed 401 (the headers are the test's), reads nothing."""

    base_url = BASE

    def __init__(self, headers: tuple[tuple[str, str], ...]) -> None:
        self.headers = headers

    def get(self, path: str) -> str:
        raise error(401, self.headers)

    def send(self, request: HttpRequest) -> str:
        if request.kind == "read":
            return self.get(request.path)
        raise AssertionError("nothing may be sent")


class KeeneticFake:
    def __init__(
        self,
        user: str = "admin",
        password: str = "secret",
        *,
        ndw4: bool = False,
        ndw2: bool = True,
        challenge: bool = True,
    ) -> None:
        self.base_url = BASE
        self.user, self.password = user, password
        self.ndw4 = ndw4
        self.ndw2 = ndw2  # False: only ndw4 is advertised, whatever X-NDM-* headers say
        self.challenge = challenge
        self.authed = False
        self.overrides: dict[str, str] = {}
        self.missing: set[str] = set()
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []
        self.logins = 0
        self.login_status: int | None = None  # answer every login POST with this HTTP error
        self.login_noop = False  # a login POST answered 200 that opens no session (a proxy)
        self.fail: dict[str, int] = {}  # path -> HTTP status to answer with once logged in
        self.apply_writes = True
        self.names: dict[str, str] = {}  # `known host` names the router was given
        self.login_exception: Exception | None = None
        self.static: list[dict[str, str]] = json.loads(fixture("dhcp_host.json"))
        # how this router shows an EMPTY binding table: None = `[]`, an int = that HTTP status,
        # a string = that body (the real firmware's answer is not known)
        self.empty_answer: int | str | None = None
        self.write_answer = '{"status":[{"status":"message","message":"saving (http/rci)."}]}'

    def expire(self) -> None:
        self.authed = False

    def _challenge_error(self) -> HttpStatusError:
        www = f'x-ndw2-interactive realm="{REALM}" challenge="{CHALLENGE}"' if self.ndw2 else ""
        headers = [("Set-Cookie", "sess=abc; HttpOnly")]
        if self.challenge:
            headers += [("X-NDM-Realm", REALM), ("X-NDM-Challenge", CHALLENGE)]
        else:
            www = ""
        if self.ndw4:
            www = (www + ", " if www else "") + 'x-ndw4-interactive realm="' + REALM + '"'
        if www:
            headers.append(("WWW-Authenticate", www))
        return error(401, tuple(headers))

    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        if path == "/auth":
            if self.authed:
                return "{}"
            raise self._challenge_error()
        if not self.authed:
            raise error(401)
        if path in self.fail:
            raise error(self.fail[path])
        if path in self.missing or path not in READS:
            raise error(404)
        if path in self.overrides:
            return self.overrides[path]
        if path == "/rci/ip/dhcp/host":
            return self._static_table()
        if path == "/rci/show/ip/hotspot" and self.names:
            data = json.loads(fixture(READS[path]))
            for row in data["host"]:
                row["name"] = self.names.get(row["mac"], row.get("name", ""))
            return json.dumps(data)
        return fixture(READS[path])

    def _static_table(self) -> str:
        if not self.static and self.empty_answer is not None:
            if isinstance(self.empty_answer, int):
                raise error(self.empty_answer)
            return self.empty_answer
        return json.dumps(self.static)

    def send(self, request: HttpRequest) -> str:
        if request.kind == "read":  # ``sent`` lists what changes state: logins and writes
            return self.get(request.path)
        self.sent.append(request)
        if request.kind == "login":
            return self._login(request)
        if request.kind == "write":
            if not self.authed:
                raise error(401)
            if self.apply_writes:
                self._apply(request.json_body)
            return self.write_answer
        return self.get(request.path)

    def _login(self, request: HttpRequest) -> str:
        self.logins += 1
        if self.login_exception is not None:
            raise self.login_exception
        if self.login_status is not None:
            raise error(self.login_status)
        if self.login_noop:
            return "<html>sign in</html>"
        body = request.json_body
        md5 = hashlib.md5(
            f"{self.user}:{REALM}:{self.password}".encode(), usedforsecurity=False
        ).hexdigest()
        expected = hashlib.sha256((CHALLENGE + md5).encode()).hexdigest()
        if body.get("login") == self.user and body.get("password") == expected:
            self.authed = True
            return "{}"
        raise error(401)

    def _apply(self, commands: list[dict[str, object]]) -> None:
        for command in commands:
            known = command.get("known", {}).get("host")  # type: ignore[attr-defined]
            if known:
                self.names[known["mac"]] = known["name"]
            host = command.get("ip", {}).get("dhcp", {}).get("host")  # type: ignore[attr-defined]
            if not host:
                continue
            self.static = [b for b in self.static if b["mac"] != host["mac"]]
            if not host.get("no"):
                self.static.append({"mac": host["mac"], "ip": host["ip"]})
