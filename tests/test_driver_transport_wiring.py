"""Drivers over the REAL ``HttpTransport`` on the loopback interface: the transport's request flags
(``replay_on_upgrade``, ``same_origin_only``, ``keep_error_body``) must be set by the drivers that
need them. The driver tests elsewhere use fakes, which never redirect and never keep a body. (The
two ``FritzFake`` tests at the end pin the fake's own HTTP 500 mode; the real transport's 500 is
the loopback tests above them.)"""

from __future__ import annotations

import http.server
import json
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fritz_fakes import FRITZ, FritzFake
from helpers import creds
from loopback import serving

from router_cli._errors import NetworkError, RouterError
from router_cli.drivers.fritzbox import FritzBox, Tr064Fault
from router_cli.drivers.keenetic import Keenetic
from router_cli.drivers.miwifi import MiWiFi
from router_cli.drivers.openwrt import OpenWrt
from router_cli.http import HttpTransport

Answer = Callable[[str, str, bytes], tuple[int, str] | tuple[int, str, dict[str, str]]]
SESSION = "deadbeef" * 4  # a synthetic Xiaomi session id


class Server(http.server.BaseHTTPRequestHandler):
    """Answers every request from ``self.server.state``: a callable (method, path, body)."""

    def log_message(self, *_: Any) -> None:
        pass

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        answer: Answer = self.server.state  # type: ignore[attr-defined]
        status, payload, *extra = answer(self.command, self.path, body)
        data = payload.encode()
        self.send_response(status)
        for name, value in (extra[0] if extra else {}).items():
            self.send_header(name, value)
        if 300 <= status < 400:
            self.send_header("Location", payload)
            data = b""
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _handle


@contextmanager
def tls_router(
    monkeypatch: pytest.MonkeyPatch,
    cert_files: tuple[str, str],
    plain: Answer,
    secure: Answer,
) -> Iterator[tuple[str, str]]:
    """(http base, https base) of one host: ``plain`` answers on http, ``secure`` over TLS."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    server.state = secure  # type: ignore[attr-defined]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*cert_files)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    https = f"https://127.0.0.1:{server.server_address[1]}"
    try:
        with serving(Server, plain, monkeypatch) as http_base:
            yield http_base, https
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def redirect_everything(to: dict[str, str]) -> Answer:
    """307 to the https base for every request (307 keeps the method and the body)."""
    return lambda method, path, body: (307, to["https"] + path)


# ── OpenWrt: the login is a POST with a body and no GET before it ────────────
def test_an_openwrt_login_survives_an_http_to_https_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    where: dict[str, str] = {}
    seen: list[tuple[str, bytes]] = []

    def secure(method: str, path: str, body: bytes) -> tuple[int, str]:
        seen.append((path, body))
        return 200, json.dumps(
            {"jsonrpc": "2.0", "id": 1, "result": [0, {"ubus_rpc_session": "S"}]}
        )

    with tls_router(monkeypatch, cert, redirect_everything(where), secure) as (base, https):
        where["https"] = https
        transport = HttpTransport(base)
        driver = OpenWrt(transport)
        driver.login("root", "pw")
        assert driver.session_active() and transport.base_url == https
    assert seen[0][0] == "/ubus" and b'"pw"' in seen[0][1]


def test_an_openwrt_read_survives_an_http_to_https_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    where: dict[str, str] = {}

    def secure(method: str, path: str, body: bytes) -> tuple[int, str]:
        return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": [0, {"uptime": 7}]})

    with tls_router(monkeypatch, cert, redirect_everything(where), secure) as (base, https):
        where["https"] = https
        driver = OpenWrt(HttpTransport(base), creds("root", "pw"))
        driver._sid = "S"  # a session this driver already holds
        assert driver.call("system", "info") == {"uptime": 7}


# ── Xiaomi: the login POST; the session id never reaches an error text ───────
def test_a_xiaomi_login_post_is_replayed_over_the_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    where: dict[str, str] = {}
    login_bodies: list[bytes] = []
    init = json.dumps({"model": "xiaomi.router.test", "newEncryptMode": 0})

    def plain(method: str, path: str, body: bytes) -> tuple[int, str]:
        if method == "GET":  # init_info is answered in the clear; only the login is redirected
            return 200, init
        return 307, where["https"] + path

    def secure(method: str, path: str, body: bytes) -> tuple[int, str]:
        login_bodies.append(body)
        return 200, json.dumps({"code": 0, "token": SESSION})

    with tls_router(monkeypatch, cert, plain, secure) as (base, https):
        where["https"] = https
        transport = HttpTransport(base)
        driver = MiWiFi(transport)
        driver.login("admin", "pw")
        assert driver.session_active() and transport.base_url == https
    assert login_bodies and b"username=admin" in login_bodies[0]


def test_a_xiaomi_error_over_the_real_transport_shows_no_session_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(method: str, path: str, body: bytes) -> tuple[int, str]:
        if path.endswith("/xqsystem/login"):
            return 200, json.dumps({"code": 0, "token": SESSION})
        if "init_info" in path:
            return 200, json.dumps({"model": "xiaomi.router.test"})
        return 500, "boom"

    with serving(Server, answer, monkeypatch) as base:
        driver = MiWiFi(HttpTransport(base), creds("admin", "pw"))
        with pytest.raises(RouterError) as err:
            driver.api("xqsystem/device_list")
    shown = f"{err.value.what} {err.value.why}"
    assert SESSION not in shown and ";stok=<session>" in shown


# ── Keenetic: a challenge must come from the router that was asked ───────────
def test_a_keenetic_challenge_from_another_origin_is_not_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    challenged: list[str] = []

    def other(method: str, path: str, body: bytes) -> tuple[int, str]:
        challenged.append(path)
        return 401, ""

    with serving(Server, other, monkeypatch) as elsewhere:

        def router(method: str, path: str, body: bytes) -> tuple[int, str]:
            return 302, elsewhere + path

        with serving(Server, router, monkeypatch) as base:
            driver = Keenetic(HttpTransport(base))
            with pytest.raises(NetworkError) as err:
                driver.preflight()
    assert "redirected to" in err.value.what
    assert challenged == []  # not even asked


def test_a_keenetic_challenge_follows_the_routers_own_https_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    where: dict[str, str] = {}
    challenge = {"X-NDM-Realm": "Keenetic Test", "X-NDM-Challenge": "c0ffee"}

    def secure(method: str, path: str, body: bytes) -> tuple[int, str, dict[str, str]]:
        return 401, "", challenge

    with tls_router(monkeypatch, cert, redirect_everything(where), secure) as (base, https):
        where["https"] = https
        transport = HttpTransport(base)
        note = Keenetic(transport).preflight()
        assert note and "challenge-response" in note and transport.base_url == https


# ── FRITZ!Box: a SOAP fault travels with HTTP 500 ────────────────────────────
SOAP_FAULT = (
    '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
    "<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
    '<detail><UPnPError xmlns="urn:dslforum-org:control-1-0"><errorCode>401</errorCode>'
    "<errorDescription>Invalid Action</errorDescription></UPnPError></detail></s:Fault>"
    "</s:Body></s:Envelope>"
)


@contextmanager
def _fritz_over_loopback(
    monkeypatch: pytest.MonkeyPatch, answer_to_post: str
) -> Iterator[tuple[FritzBox, list[bytes]]]:
    description = (FRITZ / "tr64desc.xml").read_text()
    posted: list[bytes] = []

    def answer(method: str, path: str, body: bytes) -> tuple[int, str]:
        if method == "GET":
            return 200, description if path == "/tr64desc.xml" else ""
        posted.append(body)
        return 500, answer_to_post

    with serving(Server, answer, monkeypatch) as base:
        yield FritzBox(HttpTransport(base), creds("tester", "secret")), posted


def test_a_fritzbox_soap_fault_with_http_500_is_read_over_the_real_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with (
        _fritz_over_loopback(monkeypatch, SOAP_FAULT) as (box, posted),
        pytest.raises(Tr064Fault) as err,
    ):
        box.uptime_s()
    assert err.value.code == 401 and posted


@pytest.mark.parametrize(
    "page", ["<html><body>Internal Server Error</body></html>", "not xml at all", ""]
)
def test_a_fritzbox_500_that_is_not_a_soap_answer_is_reported_as_a_failed_action(
    monkeypatch: pytest.MonkeyPatch, page: str
) -> None:
    with _fritz_over_loopback(monkeypatch, page) as (box, _), pytest.raises(RouterError) as err:
        box.uptime_s()
    assert not isinstance(err.value, Tr064Fault)
    assert "failed" in err.value.what and "HTTP 500" in err.value.why


def test_a_fritzbox_soap_fault_sent_with_http_500_is_read() -> None:
    fake = FritzFake()
    fake.faults_as_http_500 = True
    fake.faults[("DeviceInfo:1", "GetInfo")] = 401
    driver = FritzBox(fake, creds("tester", "secret"))
    with pytest.raises(Tr064Fault) as err:
        driver.uptime_s()
    assert err.value.code == 401
    assert fake.sent and all(r.keep_error_body for r in fake.sent)


def test_a_fritzbox_login_challenge_sent_with_http_500_is_answered() -> None:
    fake = FritzFake()
    fake.faults_as_http_500 = True  # the Unauthenticated challenge is a fault too
    driver = FritzBox(fake, creds("tester", "secret"))
    assert driver.uptime_s() is not None
    assert fake.client_auths  # the driver answered the challenge it read from the 500's body


def test_an_openwrt_preflight_upgrades_the_transport_before_any_password_goes_out(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    where: dict[str, str] = {}
    plain_seen: list[str] = []

    def plain(method: str, path: str, body: bytes) -> tuple[int, str]:
        plain_seen.append(method)
        return 307, where["https"] + path

    def secure(method: str, path: str, body: bytes) -> tuple[int, str]:
        return 200, "<html>LuCI</html>"

    with tls_router(monkeypatch, cert, plain, secure) as (base, https):
        where["https"] = https
        transport = HttpTransport(base)
        OpenWrt(transport).preflight()
        assert transport.base_url == https
    assert plain_seen == ["GET"]  # nothing with a body ever went to the plain address


def test_a_soap_fault_code_that_is_not_ascii_digits_is_no_traceback() -> None:
    from router_cli.drivers.fritzbox import parse_reply

    fault = SOAP_FAULT.replace("<errorCode>401</errorCode>", "<errorCode>\u00b2</errorCode>")
    assert parse_reply(fault).fault == (0, "Invalid Action")


def test_an_openwrt_preflight_accepts_lucis_403_for_a_request_without_a_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(method: str, path: str, body: bytes) -> tuple[int, str, dict[str, str]]:
        return 403, "", {"X-LuCI-Login-Required": "yes"}

    with serving(Server, answer, monkeypatch) as base:
        assert OpenWrt(HttpTransport(base)).preflight() is None
