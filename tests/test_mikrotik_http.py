"""The MikroTik driver over real HTTP on the loopback interface: the Basic header, the JSON
content type of a PUT/PATCH, a bodiless DELETE, a 401 turned into a login error, and the write
gate of the transport. The server is a few lines of http.server around the fixture tables."""

from __future__ import annotations

import http.server
import json
from typing import Any

import pytest
from helpers import creds
from loopback import serving
from mikrotik_fakes import tables

from router_cli._errors import NetworkError, NotLoggedInError, SafetyError
from router_cli.drivers.base import execute
from router_cli.drivers.mikrotik import MikroTik
from router_cli.http import HttpTransport

BASIC = "Basic YWRtaW46c2VjcmV0"  # admin:secret


class State:
    def __init__(self) -> None:
        self.data: dict[str, Any] = tables()
        self.log: list[tuple[str, str, str | None, str | None, bytes]] = []


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _state(self) -> State:
        state: State = self.server.state  # type: ignore[attr-defined]
        return state

    def _answer(self, code: int, body: str = "") -> None:
        payload = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _handle(self) -> None:
        state = self._state()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        auth, ctype = self.headers.get("Authorization"), self.headers.get("Content-Type")
        state.log.append((self.command, self.path, auth, ctype, body))
        if auth != BASIC:
            self._answer(401, '{"error":401,"message":"Unauthorized"}')
            return
        menu, _, last = self.path.removeprefix("/rest/").rpartition("/")
        if last.startswith("*") or last == "make-static":
            record = last.removeprefix("*")
        else:
            menu, record = f"{menu}/{last}" if menu else last, ""
        rows = state.data.get(menu)
        if self.command == "GET":
            self._answer(*self._read(rows, record))
        elif self.command in ("PUT", "POST") and ctype != "application/json":
            self._answer(415)
        else:
            self._answer(*self._mutate(state, menu, record, rows or [], body))

    @staticmethod
    def _read(rows: Any, record: str) -> tuple[int, str]:
        if rows is None:
            return 400, "null"
        if not record:
            return 200, json.dumps(rows)
        found = [r for r in rows if r[".id"] == "*" + record]  # one record, as an object
        return (200, json.dumps(found[0])) if found else (404, "")

    def _mutate(
        self, state: State, menu: str, record: str, rows: list[Any], body: bytes
    ) -> tuple[int, str]:
        if self.command == "PUT":
            row = {".id": "*99", "dynamic": "false", **json.loads(body)}
            state.data[menu].append(row)
            return 201, json.dumps(row)
        if self.command == "DELETE":
            state.data[menu] = [r for r in rows if r[".id"] != "*" + record]
            return 204, ""
        wanted = json.loads(body)["numbers"] if self.command == "POST" else "*" + record
        for r in rows:
            if r[".id"] == wanted:  # POST is make-static, PATCH updates
                r.update({"dynamic": "false"} if self.command == "POST" else json.loads(body))
        return 200, "[]"

    do_GET = do_PUT = do_DELETE = do_POST = do_PATCH = _handle


def test_reads_and_a_reservation_over_real_http(monkeypatch: pytest.MonkeyPatch) -> None:
    state = State()
    with serving(Handler, state, monkeypatch) as base:
        transport = HttpTransport(base)
        d = MikroTik(transport, creds("admin", "secret"))
        d.login("admin", "secret")
        assert d.info().model == "C52iG-5HaxD2HaxD"
        assert {x.mac for x in d.devices()} >= {"02:00:00:00:21:01"}

        plan = d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", "Phone")
        with pytest.raises(SafetyError):  # the transport's gate, not the driver's goodwill
            execute(plan, transport)
        transport.allow_writes = True
        execute(plan, transport)
        transport.allow_writes = False
        assert ("02:00:00:00:21:02", "10.7.0.50") in [(r.mac, r.ip) for r in d.reservations()]

    post, patch = [entry for entry in state.log if entry[0] in ("POST", "PATCH")]
    assert post[1] == "/rest/ip/dhcp-server/lease/make-static"
    assert json.loads(post[4]) == {"numbers": "*2"}
    assert patch[1] == "/rest/ip/dhcp-server/lease/*2"
    assert post[3] == patch[3] == "application/json" and post[2] == patch[2] == BASIC
    assert json.loads(patch[4]) == {"address": "10.7.0.50", "comment": "Phone"}
    # every request carries the header (no session), but the login's one credential-free probe
    assert [(e[0], e[1]) for e in state.log if e[2] != BASIC] == [("GET", "/rest/system/identity")]


def test_a_new_static_lease_is_a_json_put_and_a_removal_a_bodiless_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = State()
    with serving(Handler, state, monkeypatch) as base:
        transport = HttpTransport(base, allow_writes=True)
        d = MikroTik(transport, creds("admin", "secret"))
        execute(d.plan_reserve("02:00:00:00:21:09", "10.7.0.90", "Camera"), transport)
        execute(d.plan_unreserve("02:00:00:00:21:04"), transport)
    put, delete = [entry for entry in state.log if entry[0] in ("PUT", "DELETE")]
    assert put[3] == "application/json"
    assert json.loads(put[4]) == {
        "address": "10.7.0.90",
        "mac-address": "02:00:00:00:21:09",
        "comment": "Camera",
    }
    assert delete[1] == "/rest/ip/dhcp-server/lease/*4" and delete[4] == b""
    assert delete[3] is None  # no body, so no Content-Type either


class Redirector(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(302)
        self.send_header("Location", self.server.state + self.path)  # type: ignore[attr-defined]
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_credentials_do_not_follow_a_redirect_to_another_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    elsewhere = State()
    with (
        serving(Handler, elsewhere, monkeypatch) as other,
        serving(Redirector, other, monkeypatch) as router,
    ):
        d = MikroTik(HttpTransport(router), creds("admin", "secret"))
        with pytest.raises(NetworkError) as err:  # refused, not followed without the header
            d.login("admin", "secret")
    assert "redirected to" in err.value.what
    assert elsewhere.log == []  # the other origin was never asked, with or without credentials


class Impostor(http.server.BaseHTTPRequestHandler):
    """Another origin that answers a JSON object with a name to anybody."""

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        payload = b'{"name": "somebody-else"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def test_a_login_redirected_to_another_origin_is_not_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with (
        serving(Impostor, None, monkeypatch) as other,
        serving(Redirector, other, monkeypatch) as router,
    ):
        d = MikroTik(HttpTransport(router), creds("admin", "secret"))
        with pytest.raises(NetworkError) as err:  # the impostor's JSON never reaches `login`
            d.login("admin", "secret")
        assert "redirected to" in err.value.what and not d.session_active()


def test_a_real_login_is_verified_over_real_http(monkeypatch: pytest.MonkeyPatch) -> None:
    state = State()
    with serving(Handler, state, monkeypatch) as base:
        d = MikroTik(HttpTransport(base), creds("admin", "secret"))
        d.login("admin", "secret")
    assert [entry[2] for entry in state.log] == [BASIC, None]  # with credentials, then without


def test_a_real_401_is_a_login_error(monkeypatch: pytest.MonkeyPatch) -> None:
    with serving(Handler, State(), monkeypatch) as base:
        d = MikroTik(HttpTransport(base), creds("admin", "nope"))
        with pytest.raises(NotLoggedInError):
            d.login("admin", "nope")
        assert not d.session_active()


class Hop(http.server.BaseHTTPRequestHandler):
    """Redirects to the URL in its state."""

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(302)
        self.send_header("Location", self.server.state)  # type: ignore[attr-defined]
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_a_redirect_chain_that_leaves_the_host_is_not_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Router -> another host (header stripped) -> that host over HTTPS must not make the
    transport re-send the ORIGINAL request, header included, to the other host. ``localhost``
    stands for the other host: it is a different name for the same loopback server."""
    with (
        serving(Handler, State(), monkeypatch) as other,
        serving(
            Hop, other.replace("127.0.0.1", "localhost").replace("http:", "https:"), monkeypatch
        ) as hop,
        serving(Hop, hop.replace("127.0.0.1", "localhost"), monkeypatch) as router,
    ):
        d = MikroTik(HttpTransport(router), creds("admin", "secret"))
        with pytest.raises(NetworkError) as err:
            d.login("admin", "secret")
    assert "redirected to localhost" in err.value.what
