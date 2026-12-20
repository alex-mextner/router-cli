"""``HttpTransport`` redirect, cookie and error-text safety, over real HTTP on the loopback
interface. Two servers on 127.0.0.1 are two ORIGINS (the port is part of it); ``localhost`` is
another host name for the same loopback server."""

from __future__ import annotations

import http.server
import shutil
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.cookiejar import CookieJar
from typing import Any

import pytest
from loopback import serving

from router_cli._errors import NetworkError, SafetyError
from router_cli.http import (
    HttpRequest,
    HttpStatusError,
    HttpTransport,
    check_path,
    is_lan_host,
    lan_tls_context,
)

SECRET_HEADERS = (
    ("Authorization", "Basic c2VjcmV0"),
    ("Referer", "http://router/session-token"),
    ("X-Session", "abc123"),
)


class Seen:
    """What the server behind a Recorder received, one dict per request."""

    def __init__(self, location: str = "", cookie: str = "") -> None:
        self.location = location  # where a /go request is redirected
        self.routes: dict[str, str] = {}  # per-path override of ``location``
        self.redirects = True  # False: /go is answered like any other path
        self.cookie = cookie  # Set-Cookie sent on every answer
        self.log: list[dict[str, Any]] = []


class Recorder(http.server.BaseHTTPRequestHandler):
    """Logs every request; ``/go`` redirects to ``state.location``; ``/boom`` is HTTP 500."""

    def log_message(self, *_: Any) -> None:
        pass

    def _handle(self) -> None:
        state: Seen = self.server.state  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        state.log.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        )
        if state.redirects and self.path.startswith("/go"):
            self.send_response(302)
            self.send_header("Location", state.routes.get(self.path, state.location))
            self.send_header("Content-Length", "0")
            if state.cookie:
                self.send_header("Set-Cookie", state.cookie)
            self.end_headers()
        elif self.path.startswith("/boom"):
            payload = b"<fault>UPnPError 401</fault>"
            self.send_response(500)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            if state.cookie:
                self.send_header("Set-Cookie", state.cookie)
            self.end_headers()
            self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_DELETE = _handle


@contextmanager
def two_origins(
    monkeypatch: pytest.MonkeyPatch, **second: str
) -> Iterator[tuple[str, Seen, str, Seen]]:
    first_state, second_state = Seen(), Seen(**second)
    with (
        serving(Recorder, second_state, monkeypatch) as other,
        serving(Recorder, first_state, monkeypatch) as router,
    ):
        yield router, first_state, other, second_state


def _only_user_agent(entry: dict[str, Any]) -> bool:
    names = set(entry["headers"]) - {"host", "connection", "accept-encoding"}
    return names == {"user-agent"}


@pytest.mark.parametrize("other_host", ["127.0.0.1", "localhost"], ids=["other-port", "other-host"])
def test_a_redirect_to_another_origin_carries_no_header_and_no_cookie(
    monkeypatch: pytest.MonkeyPatch, other_host: str
) -> None:
    with two_origins(monkeypatch) as (router, router_seen, other, other_seen):
        target = other.replace("127.0.0.1", other_host)
        router_seen.location = target + "/landing"
        transport = HttpTransport(router, cookies=CookieJar())
        assert transport.cookies is not None
        transport.cookies.set_cookie(_cookie("127.0.0.1", "sid", "s3cret"))
        transport.send(HttpRequest("GET", "/go-here", headers=SECRET_HEADERS))
    sent = router_seen.log[-1]["headers"]
    assert sent["authorization"] and sent["referer"] and sent["x-session"]  # the router got them
    assert other_seen.log and _only_user_agent(other_seen.log[-1])  # nothing at all went along


def _cookie(host: str, name: str, value: str) -> Any:
    from http.cookiejar import Cookie

    return Cookie(
        0, name, value, None, False, host, True, False, "/", True, False, None, False, None,
        None, {},
    )  # fmt: skip


def test_a_redirect_inside_the_origin_keeps_headers_and_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, rs, *_):
        rs.routes["/go-same"] = router + "/landing"
        rs.cookie = "sid=own; path=/"
        transport = HttpTransport(router, cookies=CookieJar())
        transport.get("/plain")
        transport.send(HttpRequest("GET", "/go-same", headers=SECRET_HEADERS))
    landing = rs.log[-1]
    assert landing["path"] == "/landing" and landing["headers"]["cookie"] == "sid=own"
    assert landing["headers"]["authorization"] and landing["headers"]["referer"]


def test_a_cookie_is_not_sent_to_or_taken_from_another_port_of_the_same_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch, cookie="foreign=1; path=/") as (router, rs, other, os_):
        rs.location = other + "/landing"
        rs.cookie = "sid=own; path=/"
        transport = HttpTransport(router, cookies=CookieJar())
        transport.get("/plain")  # the router sets its cookie
        transport.get("/go-away")  # redirected to the same host, ANOTHER port
        assert "cookie" not in os_.log[-1]["headers"]  # the credential cookie stayed home
        names = {c.name for c in transport.cookies}  # type: ignore[union-attr]
        assert names == {"sid"}  # and what the other port set was never stored
        assert transport.get("/plain") == "ok"
        assert rs.log[-1]["headers"]["cookie"] == "sid=own"  # still sent to its own origin


def test_a_cookie_does_not_come_back_through_a_chain_that_left_the_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """router -> other port -> back to the router: the second visit to the router's own origin is
    still part of a chain that left it, so it carries no state either."""
    with two_origins(monkeypatch) as (router, rs, other, os_):
        rs.cookie = "sid=own; path=/"
        os_.location = router + "/landing"
        rs.location = other + "/go-back"
        transport = HttpTransport(router, cookies=CookieJar())
        transport.get("/plain")
        transport.send(HttpRequest("GET", "/go-away", headers=SECRET_HEADERS))
    back = rs.log[-1]
    assert back["path"] == "/landing" and _only_user_agent(back)


def test_a_chain_that_left_the_origin_and_came_back_does_not_upgrade_base_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """router -> http://localhost:<other> (another host) -> http://127.0.0.1:<router> (the
    router's own name again) -> https upgrade of THAT: the chain left the origin, so the upgrade
    must neither replay the original request nor move base_url."""
    with two_origins(monkeypatch) as (router, rs, other, os_):
        rs.routes["/go-first"] = other.replace("127.0.0.1", "localhost") + "/go-on"
        os_.routes["/go-on"] = router + "/go-back"
        rs.routes["/go-back"] = "https://127.0.0.1:1/landing"
        transport = HttpTransport(router)
        with pytest.raises(NetworkError) as exc:
            transport.send(HttpRequest("GET", "/go-first", headers=SECRET_HEADERS))
        assert transport.base_url == router
    assert "redirected to" in exc.value.what
    assert [e["path"] for e in rs.log] == ["/go-first", "/go-back"]  # never replayed


@contextmanager
def two_hosts_one_tls(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> Iterator[tuple[str, Seen, str, Seen]]:
    """(http router, its state, https base of the SAME host on another port, its state)."""
    secure_state, router_state = Seen(), Seen()
    secure_state.redirects = False
    secure = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    secure.state = secure_state  # type: ignore[attr-defined]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*cert)
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    thread = threading.Thread(target=secure.serve_forever, daemon=True)
    thread.start()
    try:
        with serving(Recorder, router_state, monkeypatch) as router:
            router_state.location = f"https://127.0.0.1:{secure.server_address[1]}/landing"
            yield (
                router,
                router_state,
                f"https://127.0.0.1:{secure.server_address[1]}",
                secure_state,
            )
    finally:
        secure.shutdown()
        secure.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="module")
def cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    """A throwaway self-signed certificate for 127.0.0.1 (the transport does not verify LAN
    addresses); created at test time so no key material lives in the repository."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is needed to make a throwaway certificate")
    folder = tmp_path_factory.mktemp("tls")
    crt, key = str(folder / "crt.pem"), str(folder / "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", key, "-out", crt],
        check=True, capture_output=True,
    )  # fmt: skip
    return crt, key


def test_a_get_is_replayed_over_the_same_host_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    with two_hosts_one_tls(monkeypatch, cert) as (router, rs, secure, ss):
        transport = HttpTransport(router, cookies=CookieJar())
        rs.cookie = "sid=plain; path=/"
        transport.get("/plain")  # a cookie set over http
        assert transport.get("/go") == "ok"
        assert transport.base_url == secure
    assert ss.log[-1]["path"] == "/go" and "cookie" not in ss.log[-1]["headers"]
    assert len(transport.cookies) == 0  # type: ignore[arg-type]  # not the https origin's


def test_a_post_with_a_body_is_not_replayed_over_the_upgrade(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    with two_hosts_one_tls(monkeypatch, cert) as (router, _, secure, ss):
        transport = HttpTransport(router)
        login = HttpRequest("POST", "/go-login", kind="login", fields=(("password", "pw"),))
        with pytest.raises(NetworkError) as exc:
            transport.send(login)
    assert transport.base_url == router  # the upgrade was refused, not half-done
    assert ss.log == []  # the https side never saw the password
    shown = exc.value.what + exc.value.why + exc.value.how
    assert "not re-sent" in exc.value.why and f"--host {secure}" in exc.value.how
    assert "pw" not in shown


def test_a_marked_post_is_replayed_over_the_upgrade_with_its_body(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    with two_hosts_one_tls(monkeypatch, cert) as (router, _, _secure, ss):
        transport = HttpTransport(router)
        marked = HttpRequest("POST", "/go", fields=(("a", "1"),), replay_on_upgrade=True)
        assert transport.send(marked) == "ok"
    assert (ss.log[-1]["method"], ss.log[-1]["path"], ss.log[-1]["body"]) == ("POST", "/go", b"a=1")


@pytest.mark.parametrize(
    "request_",
    [
        HttpRequest("POST", "/go"),  # no body, but not a read: a write or a token fetch
        HttpRequest("DELETE", "/go", kind="write"),
        HttpRequest("GET", "/go", headers=(("Authorization", "Basic c2VjcmV0"),)),
        HttpRequest("GET", "/go", headers=(("Referer", "http://router/session-token"),)),
    ],
    ids=["bodiless-post", "delete", "authorization", "referer"],
)
def test_only_a_plain_get_is_replayed_over_the_upgrade_unmarked(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str], request_: HttpRequest
) -> None:
    with two_hosts_one_tls(monkeypatch, cert) as (router, _, _secure, ss):
        transport = HttpTransport(router, allow_writes=True)
        with pytest.raises(NetworkError):
            transport.send(request_)
    assert ss.log == [] and transport.base_url == router


def test_a_strict_request_is_never_upgraded(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    with (
        two_hosts_one_tls(monkeypatch, cert) as (router, _, secure, ss),
        pytest.raises(NetworkError) as exc,
    ):
        HttpTransport(router).send(HttpRequest("GET", "/go", same_origin_only=True))
    assert ss.log == [] and f"--host {secure}" in exc.value.how


def test_a_redirect_from_a_lan_https_host_to_a_public_one_is_refused(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    """The unverified-TLS exemption belongs to LAN addresses; a LAN router redirecting to a public
    https host must not get that host's certificate waved through."""
    with two_hosts_one_tls(monkeypatch, cert) as (_router, _, secure, ss):
        ss.redirects = True
        ss.routes["/go"] = "https://router.example.invalid/landing"
        with pytest.raises(NetworkError) as exc:
            HttpTransport(secure).get("/go")
    assert "not a LAN address" in exc.value.why and "router.example.invalid" in exc.value.what


def test_a_redirect_naming_an_odd_port_is_not_turned_into_a_command_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, rs, *_):
        rs.location = "https://127.0.0.1:80$(id)/landing"
        with pytest.raises(NetworkError) as exc:
            HttpTransport(router).send(HttpRequest("POST", "/go", fields=(("a", "1"),)))
    assert "$(" not in exc.value.what + exc.value.why + exc.value.how
    assert "invalid port" in exc.value.why


def test_a_request_can_refuse_to_leave_its_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    with two_origins(monkeypatch) as (router, rs, other, os_):
        rs.location = other + "/landing"
        with pytest.raises(NetworkError) as exc:
            HttpTransport(router).send(HttpRequest("GET", "/go", same_origin_only=True))
        assert "redirected to 127.0.0.1" in exc.value.what
        assert os_.log == []  # not even a stateless request went out
        assert HttpTransport(router).send(HttpRequest("GET", "/go")) == "ok"  # default: followed


def test_a_redirect_to_a_logout_page_on_another_port_of_the_host_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, rs, other, os_):
        rs.location = other + "/logout.asp"
        with pytest.raises(SafetyError):
            HttpTransport(router).get("/go")
    assert os_.log == []


def test_an_error_text_never_carries_a_session_token_or_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, *_):
        path = "/boom/cgi-bin/luci/;stok=0123456789abcdef0123456789abcdef/admin?sid=SECRETSID"
        with pytest.raises(HttpStatusError) as exc:
            HttpTransport(router).get(path)
        legacy = "/boom/QWERTYUIOPASDFGH/userRpm/StatusRpm.htm"
        with pytest.raises(HttpStatusError) as legacy_exc:
            HttpTransport(router).get(legacy)
        adjacent = "/boom/0123456789abcdef0123456789abcdef?sid=SECRETSID2"
        with pytest.raises(HttpStatusError) as adjacent_exc:
            HttpTransport(router).get(adjacent)
    assert "SECRETSID2" not in adjacent_exc.value.what + adjacent_exc.value.why
    shown = exc.value.what + exc.value.why
    assert "0123456789abcdef" not in shown and "SECRETSID" not in shown
    assert "answered HTTP 500" in exc.value.what and exc.value.status == 500
    assert "QWERTYUIOPASDFGH" not in legacy_exc.value.what
    assert "/boom/" in exc.value.what  # the useful part of the path stays


def test_an_http_error_body_is_exposed_only_where_the_driver_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, *_):
        transport = HttpTransport(router)
        with pytest.raises(HttpStatusError) as plain:
            transport.get("/boom")
        with pytest.raises(HttpStatusError) as asked:
            transport.send(HttpRequest("POST", "/boom", keep_error_body=True))
    assert plain.value.body == ""
    assert asked.value.body == "<fault>UPnPError 401</fault>" and asked.value.status == 500


def test_a_redirect_to_a_percent_encoded_logout_page_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for target in ("/lo%67out.asp", "//logout.asp", "/lo%2567out.asp"):
        with two_origins(monkeypatch) as (router, rs, other, os_):
            rs.location = other + target
            with pytest.raises(SafetyError):
                HttpTransport(router).get("/go")
        assert os_.log == []


def test_a_foreign_host_cannot_redirect_within_itself_to_a_logout_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with two_origins(monkeypatch) as (router, rs, other, os_):
        rs.location = other + "/go-on"
        os_.routes["/go-on"] = other + "/logout.asp"
        with pytest.raises(SafetyError):
            HttpTransport(router).get("/go")
    assert [e["path"] for e in os_.log] == ["/go-on"]


def test_a_refused_path_is_shown_without_its_query(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SafetyError) as exc:
        HttpTransport("http://127.0.0.1:9").get("/reboot.asp?stok=SECRETTOKEN")
    assert "SECRETTOKEN" not in exc.value.what


def test_a_malformed_redirect_address_is_a_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    with two_origins(monkeypatch) as (router, rs, *_):
        rs.location = "http://[fe80::1/landing"
        with pytest.raises(NetworkError) as exc:
            HttpTransport(router).get("/go")
    assert "malformed redirect" in exc.value.what


def test_a_value_error_that_is_not_a_redirect_is_not_called_one() -> None:
    with pytest.raises(UnicodeError):  # a bad host label: not something a router sent
        HttpTransport("http://router..lan").get("/")


def test_a_lan_https_host_cannot_name_a_public_host_with_an_escaped_lan_prefix(
    monkeypatch: pytest.MonkeyPatch, cert: tuple[str, str]
) -> None:
    """urllib dials the percent-decoded name: ``10.0.0.1%2eexample.invalid`` is a public DNS
    name, not the LAN address that ``urlsplit`` shows."""
    with two_hosts_one_tls(monkeypatch, cert) as (_router, _, secure, ss):
        ss.redirects = True
        ss.routes["/go"] = "https://10.0.0.1%2eexample.invalid/landing"
        with pytest.raises(NetworkError) as exc:
            HttpTransport(secure).get("/go")
    assert "not a LAN address" in exc.value.why


@pytest.mark.parametrize(
    "path", ["/boom(v1)?sid=SECRETX", "/boom+?sid=SECRETX", "/boom,a?sid=SECRETX"]
)
def test_a_query_is_cut_after_any_path_character(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    with two_origins(monkeypatch) as (router, *_), pytest.raises(HttpStatusError) as exc:
        HttpTransport(router).get(path)
    assert "SECRETX" not in exc.value.what


def test_an_ipv6_scope_id_is_case_sensitive_in_an_origin() -> None:
    from router_cli.http import _origin

    assert _origin("http://[fe80::1%25LAN0]/") != _origin("http://[fe80::1%25lan0]/")
    assert _origin("http://[FE80::1%25lan0]/") == _origin("http://[fe80::1%25lan0]/")


def test_the_lan_tls_exemption_follows_the_host_urllib_dials() -> None:
    assert lan_tls_context("https://10.0.0.1/") is not None
    assert lan_tls_context("https://[fe80::1%25eth0]/") is not None
    assert lan_tls_context("https://10.0.0.1%2eexample.invalid/") is None
    assert not is_lan_host("10.0.0.1%eth0")  # a scope id belongs to an IPv6 literal
    assert not is_lan_host("::ffff:8.8.8.8")  # an IPv4-mapped PUBLIC address


def test_repeated_percent_encoding_cannot_hide_a_logout_path() -> None:
    with pytest.raises(SafetyError):
        check_path("/lo%252525252567out.asp")
