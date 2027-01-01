"""``HttpTransport`` over real HTTP (loopback): the opt-in session cookie, the extra request
headers, and a gateway that hangs up in the middle of an answer."""

from __future__ import annotations

import http.client
import http.server
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.cookiejar import CookieJar
from typing import Any

import pytest
from loopback import serving

from router_cli._errors import NetworkError, RouterCliError, RouterError
from router_cli.drivers.ubee_evw32c import UbeeEVW32C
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


class RedirectHandler(Handler):
    def do_GET(self) -> None:
        state = self.server.state
        state["requested"].append(self.path)
        if self.path in ("/start", "/goform/login") or self.path == state.get("redirect_from"):
            self.send_response(state.get("code", 302))
            self.send_header("Location", urllib.parse.quote(state["location"], safe=":/%?&=#"))
            self.end_headers()
        elif self.path == "/denied":
            self.send_error(403)
        elif self.path == "/truncated":
            super().do_GET()
        elif self.path == "/no-response":
            self.close_connection = True
        else:
            state.setdefault("followups", []).append(
                (self.headers.get("Authorization"), self.headers.get("Content-Length"))
            )
            self.reply("final")

    def do_POST(self) -> None:
        self.server.state.setdefault("posts", []).append(self.path)
        self.rfile.read(int(self.headers["Content-Length"]))
        self.do_GET()


@pytest.mark.parametrize("destination", ["/reset", "/re%73et", "different-port", "different-host"])
def test_read_redirect_stays_on_the_approved_address_and_path(
    destination: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    origin: dict[str, list[str] | str] = {"requested": []}
    final: dict[str, list[str] | str] = {"requested": []}
    with (
        serving(RedirectHandler, final, monkeypatch) as other,
        serving(RedirectHandler, origin, monkeypatch) as url,
    ):
        monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
        origin["location"] = {
            "different-port": f"{other}/final",
            "different-host": f"{url.replace('127.0.0.1', 'localhost')}/final",
        }.get(destination, destination)
        with pytest.raises(RouterCliError):
            HttpTransport(url).get("/start")
    assert origin["requested"] == ["/start"] and final["requested"] == []


@pytest.mark.parametrize("kind", ["login", "write"])
def test_post_redirect_becomes_a_get_without_credentials(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"requested": [], "location": "/final"}
    with serving(RedirectHandler, state, monkeypatch) as url:
        if kind == "login":
            request = HttpRequest(
                "POST",
                "/start",
                kind="login",
                headers=(("Authorization", "synthetic-header"),),
            )
        else:
            request = HttpRequest(
                "POST",
                "/start",
                kind="write",
                fields=(("password", "example"),),
                secret_fields=frozenset({"password"}),
            )
        assert HttpTransport(url, allow_writes=True).send(request) == "final"
    assert state["requested"] == ["/", "/start", "/final"]
    assert state["posts"] == ["/start"]
    assert state["followups"][-1] == (None, None)


def test_blocked_followup_reports_the_write_outcome_as_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"requested": [], "location": "/reset"}
    with serving(RedirectHandler, state, monkeypatch) as url:
        transport = HttpTransport(url, allow_writes=True)
        with pytest.raises(RouterCliError, match="POST sent; outcome unknown"):
            transport.send(HttpRequest("POST", "/start", kind="write"))
        assert not transport.sent
    assert state["requested"] == ["/", "/start"]
    assert state["posts"] == ["/start"]


@pytest.mark.parametrize("path", ["/truncated", "/no-response"])
def test_incomplete_write_response_does_not_claim_the_router_was_unreachable(
    path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"requested": []}
    with serving(RedirectHandler, state, monkeypatch) as url:
        transport = HttpTransport(url, allow_writes=True)
        with pytest.raises(RouterCliError, match="POST sent; outcome unknown"):
            transport.send(HttpRequest("POST", path, kind="write"))
    assert state["posts"] == [path]


def test_307_upgrades_the_transport_without_replaying_a_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"requested": [], "code": 307}
    with serving(RedirectHandler, state, monkeypatch) as url:
        secure = url.replace("http://", "https://")
        state["location"] = f"{secure}/final"
        transport = HttpTransport(url, allow_writes=True)
        with pytest.raises(RouterCliError, match="POST sent; outcome unknown"):
            transport.send(HttpRequest("POST", "/start", kind="write"))
        assert transport.base_url == secure and not transport.sent
    assert state["requested"] == ["/", "/start"]
    assert state["posts"] == ["/start"]


def test_ubee_closes_a_potential_session_when_login_redirect_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ROUTER_CLI_KEEP_SESSION", raising=False)
    state = {"requested": [], "location": "/reset"}
    with serving(RedirectHandler, state, monkeypatch) as url:
        driver = UbeeEVW32C(HttpTransport(url))
        with pytest.raises(RouterCliError, match="logout was sent"):
            driver.login("admin", "synthetic-password")
    assert state["requested"] == ["/", "/goform/login", "/logout.asp"]
    assert state["posts"] == ["/goform/login"]


def test_post_read_keeps_the_followups_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"requested": [], "location": "/denied"}
    with (
        serving(RedirectHandler, state, monkeypatch) as url,
        pytest.raises(RouterError, match="403"),
    ):
        HttpTransport(url).send(HttpRequest("POST", "/start"))


def test_explicit_logout_can_follow_its_own_safe_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"requested": [], "redirect_from": "/logout.asp", "location": "/signed-out/logout"}
    with serving(RedirectHandler, state, monkeypatch) as url:
        assert HttpTransport(url).send(HttpRequest("GET", "/logout.asp", kind="logout")) == "final"


def test_ubee_respects_keep_session_after_an_ambiguous_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ROUTER_CLI_KEEP_SESSION", "1")
    state = {"requested": [], "location": "/reset"}
    with (
        serving(RedirectHandler, state, monkeypatch) as url,
        pytest.raises(RouterCliError, match="logout skipped"),
    ):
        UbeeEVW32C(HttpTransport(url)).login("admin", "synthetic-password")
    assert state["requested"] == ["/", "/goform/login"]


def test_anonymous_probe_upgrades_before_the_first_post(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str, bool]] = []

    class UpgradeHandler(Handler):
        def do_GET(self) -> None:
            secure = self.headers.get("X-Test-HTTPS") == "yes"
            seen.append(("GET", self.path, secure))
            if secure:
                self.reply("ready")
            else:
                self.send_response(301)
                self.send_header("Location", f"https://127.0.0.1:{self.server.server_address[1]}/")
                self.end_headers()

        def do_POST(self) -> None:
            secure = self.headers.get("X-Test-HTTPS") == "yes"
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(("POST", self.path, secure))
            self.reply("done")

    class LoopbackHTTPS(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            req.add_unredirected_header("X-Test-HTTPS", "yes")
            # Simulate TLS over loopback; the real redirect and HTTP handlers are still used.
            return self.do_open(http.client.HTTPConnection, req)

    monkeypatch.setattr(urllib.request, "HTTPSHandler", LoopbackHTTPS)
    with serving(UpgradeHandler, None, monkeypatch) as url:
        result = HttpTransport(url).send(HttpRequest("POST", "/login", kind="login"))
    assert result == "done"
    assert seen == [("GET", "/", False), ("GET", "/", True), ("POST", "/login", True)]


def test_https_upgrade_preserves_the_original_read_path(monkeypatch: pytest.MonkeyPatch) -> None:
    class UpgradeHandler(Handler):
        def do_GET(self) -> None:
            if self.headers.get("X-Test-HTTPS") == "yes":
                self.reply(self.path)
            else:
                self.send_response(301)
                self.send_header("Location", f"https://127.0.0.1:{self.server.server_address[1]}/")
                self.end_headers()

    class LoopbackHTTPS(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            req.add_unredirected_header("X-Test-HTTPS", "yes")
            return self.do_open(http.client.HTTPConnection, req)

    monkeypatch.setattr(urllib.request, "HTTPSHandler", LoopbackHTTPS)
    with serving(UpgradeHandler, None, monkeypatch) as url:
        assert HttpTransport(url).get("/status") == "/status"


def test_read_follows_a_safe_same_origin_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"requested": [], "location": "/final"}
    with serving(RedirectHandler, state, monkeypatch) as url:
        assert HttpTransport(url).get("/start") == "final"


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
