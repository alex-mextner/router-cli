"""http — the only door between router-cli and a router's web server.

ONE REQUEST TYPE, FOUR KINDS
    Every request a driver makes is an :class:`HttpRequest` with a ``kind``:

    ``read``   a GET, or a POST that only reads (OpenWrt's ``/ubus`` JSON-RPC is POST-only
               even for reads). Always allowed, subject to the path guard.
    ``login``  the form or RPC login. Allowed, because a driver has to be able to get a
               session back, and it changes nothing on the router.
    ``logout`` ending the admin session the driver itself opened (``end_session``). The
               ONLY request allowed to name a logout page; every other guarded word still
               applies to it.
    ``write``  anything that changes router state. Refused unless the transport was built
               with ``allow_writes=True`` — which the CLI only does after ``--dry-run`` was
               NOT given and, for destructive writes, ``--yes`` WAS.

THE PATH GUARD
    Some pages act on a plain GET. On consumer gateways ``logout.asp`` ends the (often
    global) admin session and pages named for reboot, reset, restore, factory defaults,
    upgrade or backup can do far worse. No read ever touches a path containing one of those
    words; there is no flag to turn that off. The single exception is a ``kind="logout"``
    request, which may contain "logout" (and nothing else from the list).

DRY RUN
    :class:`DryRunTransport` passes reads (and logins) through to the real router, because a
    write is always computed from the page's current state, and records writes instead of
    sending them. ``render`` prints each recorded request exactly as it would go on the
    wire, with password fields redacted unless asked otherwise.

HTTPS ON THE LAN
    Redirects stay on the same host and port, except an HTTP-to-HTTPS upgrade from
    port 80 to 443. Each redirected request is a GET without body or caller headers and
    must pass the path guard. Certificates of private or link-local addresses are not
    verified; any other host is verified as usual.

SESSION COOKIES (opt-in)
    Most supported firmware keeps its session elsewhere (the Ubee: nothing, the session is
    global; OpenWrt: the ubus session id in the body; Xiaomi: a token in the URL). A driver
    whose firmware keys its session on a cookie (Huawei ONTs) sets ``HttpTransport.cookies``
    to a ``CookieJar``; from then on every answer's Set-Cookie is kept and sent back. Left at
    ``None`` (the default) no cookie is ever stored or sent. ``HttpRequest.headers`` adds
    plain request headers (a Referer the firmware checks); they never appear in dry-run
    output, so nothing secret may travel there that is not already a field.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from http.client import HTTPException
from http.cookiejar import CookieJar
from typing import Any, Literal, Protocol

from ._errors import NetworkError, PostOutcomeUnknownError, RouterCliError, RouterError, SafetyError

Kind = Literal["read", "login", "logout", "write"]

FORM = "application/x-www-form-urlencoded"
JSON = "application/json"

# Never GET a path containing any of these (case-insensitive), whatever asked for it.
DANGEROUS_PATH_WORDS = (
    "logout",
    "reboot",
    "reset",
    "restore",
    "factory",
    "default",
    "upgrade",
    "backup",
)

REDACTED = "<redacted>"


@dataclass(frozen=True)
class HttpRequest:
    """One HTTP request, fully described before it is sent (so it can be shown instead)."""

    method: str
    path: str
    kind: Kind = "read"
    fields: tuple[tuple[str, str], ...] = ()
    json_body: Any = None
    secret_fields: frozenset[str] = frozenset()
    note: str = ""
    headers: tuple[tuple[str, str], ...] = ()

    @property
    def content_type(self) -> str:
        if self.method == "GET":
            return ""
        return JSON if self.json_body is not None else FORM

    def body(self) -> bytes:
        if self.method == "GET":
            return b""
        if self.json_body is not None:
            return json.dumps(self.json_body, separators=(",", ":")).encode("utf-8")
        return urllib.parse.urlencode(list(self.fields)).encode("ascii")

    def shown_fields(self, show_secrets: bool) -> list[tuple[str, str]]:
        if show_secrets:
            return list(self.fields)
        return [(k, REDACTED if k in self.secret_fields else v) for k, v in self.fields]

    def shown_json(self, show_secrets: bool) -> Any:
        if show_secrets or not isinstance(self.json_body, dict):
            return self.json_body
        shown = {k: (REDACTED if k in self.secret_fields else v) for k, v in self.json_body.items()}
        params = shown.get("params")
        if isinstance(params, list) and len(params) == 4:
            # JSON-RPC (OpenWrt ubus): [session, object, method, args]. Hide the live session
            # token and any secret option inside args.
            sid, obj, method, args = params
            if isinstance(sid, str) and re.fullmatch(r"[0-9a-f]{32}", sid) and set(sid) != {"0"}:
                sid = "<session>"
            if isinstance(args, dict):
                args = _redact_nested(args, self.secret_fields)
            shown["params"] = [sid, obj, method, args]
        return shown

    def shown_body(self, show_secrets: bool) -> str:
        if self.json_body is not None:
            return json.dumps(self.shown_json(show_secrets), separators=(",", ":"))
        return urllib.parse.urlencode(self.shown_fields(show_secrets), safe="<>")

    def to_dict(self, base_url: str, show_secrets: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "method": self.method,
            "url": base_url + self.path,
            "kind": self.kind,
        }
        if self.method != "GET":
            out["content_type"] = self.content_type
            if self.json_body is not None:
                out["json"] = self.shown_json(show_secrets)
            else:
                out["fields"] = [[k, v] for k, v in self.shown_fields(show_secrets)]
            out["body"] = self.shown_body(show_secrets)
        if self.note:
            out["note"] = self.note
        return out


def _redact_nested(value: Any, secret_keys: frozenset[str]) -> Any:
    if isinstance(value, dict):
        return {
            k: (REDACTED if k in secret_keys else _redact_nested(v, secret_keys))
            for k, v in value.items()
        }
    return value


class Transport(Protocol):
    """What a driver talks to. Real HTTP in production, fixtures in tests."""

    base_url: str

    def get(self, path: str) -> str: ...

    def send(self, request: HttpRequest) -> str: ...


def check_path(path: str, allow_logout: bool = False) -> None:
    """Refuse any GET whose path could act on the router (logout, reboot, reset, ...).

    ``allow_logout`` (only for ``kind="logout"`` requests) lets "logout" through; every
    other word stays refused.
    """
    path_only = (
        path.partition("?")[0].partition("#")[0]
        if path.startswith("/")
        else (urllib.parse.urlsplit(path).path)
    )
    bare = urllib.parse.unquote(path_only).lower()
    for word in DANGEROUS_PATH_WORDS:
        if allow_logout and word == "logout":
            continue
        if word in bare:
            raise SafetyError(
                what=f"refusing to request {path!r}",
                why=f"paths containing {word!r} can change router state on a plain GET",
                how="router-cli never fetches logout/reboot/reset/restore/upgrade/backup pages",
            )


def normalize_base(host: str) -> str:
    host = host.strip().rstrip("/")
    if not host:
        return ""
    if "://" not in host:
        host = "http://" + host
    return host


class _UpgradeToHttps(Exception):
    def __init__(self, url: str) -> None:
        super().__init__(url)
        self.url = url


def _unknown_post(why: str) -> PostOutcomeUnknownError:
    return PostOutcomeUnknownError(
        what="POST sent; outcome unknown",
        why=why,
        how="check the router state before retrying",
    )


def _port(url: urllib.parse.SplitResult) -> int:
    port = url.port
    return port if port is not None else (443 if url.scheme == "https" else 80)


def _redirect_upgrade(source: str, target: str) -> bool | None:
    """True for a safe scheme upgrade, False for a same-service redirect, None if refused."""
    try:
        old, new = urllib.parse.urlsplit(source), urllib.parse.urlsplit(target)
        old_port, new_port = _port(old), _port(new)
    except ValueError:
        return None
    upgrade = (old.scheme, new.scheme) == ("http", "https")
    if (
        new.scheme not in ("http", "https")
        or new.hostname != old.hostname
        or new.username is not None
        or (old.scheme, new.scheme) == ("https", "http")
    ):
        return None
    if new_port != old_port and not (upgrade and (old_port, new_port) == (80, 443)):
        return None
    return upgrade


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep redirects on this device's HTTP service and apply the read path guard."""

    def __init__(self, *, allow_logout: bool = False, user_agent: str = "router-cli") -> None:
        self.allow_logout = allow_logout
        self.user_agent = user_agent
        self.post_answered = False

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self.post_answered |= req.get_method() == "POST"
        upgrade = _redirect_upgrade(req.full_url, newurl)
        if upgrade is None:
            return None
        check_path(newurl, allow_logout=self.allow_logout)
        if upgrade:
            raise _UpgradeToHttps(newurl)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            redirected.headers.clear()
            redirected.add_header("User-Agent", self.user_agent)
        return redirected


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def is_lan_host(host: str | None) -> bool:
    """A private, link-local or loopback address (or a ``.local``/``.lan`` name)."""
    text = (host or "").strip("[]").lower()
    if text.endswith((".local", ".lan", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local or ip.is_loopback


def lan_tls_context(url: str) -> ssl.SSLContext | None:
    """An UNVERIFIED TLS context for a LAN address, None (= verify) for anything else."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not is_lan_host(parts.hostname):
        return None
    return unverified_tls_context()


def unverified_tls_context() -> ssl.SSLContext:
    """For LAN devices only (callers check the address): their certificates are self-signed."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    # codeql[py/insecure-protocol]
    # Justified: only for private/link-local router addresses, which have no CA-signed
    # certificate; the alternative is plain HTTP, which is what these routers redirect from.
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


@dataclass
class HttpTransport:
    """Plain urllib. No cookies unless a driver opts in with ``cookies`` (Huawei ONTs)."""

    base_url: str
    timeout: float = 8.0
    allow_writes: bool = False
    user_agent: str = "router-cli"
    sent: list[HttpRequest] = field(default_factory=list)
    # A Host header other than the URL's: a Xiaomi node reached over IPv6 link-local
    # (``https://[fe80::1%eth0]``) only answers for ``localhost``.
    host_header: str | None = None
    # Opt-in session cookies, see the module docstring.
    cookies: CookieJar | None = None
    _checked_scheme: bool = field(default=False, init=False, repr=False)

    def get(self, path: str) -> str:
        check_path(path)
        if path == "/":
            self._checked_scheme = True
        return self._do(HttpRequest("GET", path))

    def send(self, request: HttpRequest) -> str:
        if request.method == "GET":
            check_path(request.path, allow_logout=request.kind == "logout")
        if request.kind == "write" and not self.allow_writes:
            raise SafetyError(
                what=f"refusing to send a write to {request.path}",
                why="this transport was opened read-only",
                how="this is a bug in router-cli: writes must go through the write plan",
            )
        if (
            request.method == "POST"
            and request.kind in ("login", "write")
            and not (self._checked_scheme or self.host_header)
            and self.base_url.startswith("http://")
        ):
            # A firmware redirect should establish HTTPS before sending any login or write body.
            with contextlib.suppress(RouterCliError):
                self.get("/")
        return self._do(request)

    def _request(self, request: HttpRequest, url: str) -> urllib.request.Request:
        data = request.body() if request.method != "GET" else None
        req = urllib.request.Request(url, data=data, method=request.method)
        req.add_header("User-Agent", self.user_agent)
        if self.host_header:
            req.add_header("Host", self.host_header)
        if data is not None:
            req.add_header("Content-Type", request.content_type)
        for name, value in request.headers:
            req.add_header(name, value)
        return req

    def _opener(self, url: str, redirect: _RedirectHandler) -> urllib.request.OpenerDirector:
        # The forced Host header can name localhost rather than the device we connected to.
        handlers: list[urllib.request.BaseHandler] = [
            _NoRedirectHandler() if self.host_header else redirect
        ]
        ctx = lan_tls_context(url)
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if self.cookies is not None:
            handlers.append(urllib.request.HTTPCookieProcessor(self.cookies))
        return urllib.request.build_opener(*handlers)

    def _do(self, request: HttpRequest, upgraded: bool = False) -> str:
        url = self.base_url + request.path
        req = self._request(request, url)
        redirect = _RedirectHandler(
            allow_logout=request.kind == "logout", user_agent=self.user_agent
        )
        uncertain = request.method == "POST" and request.kind in ("login", "write", "logout")
        opener = self._opener(url, redirect)
        answered = False
        try:
            # codeql[py/full-ssrf]
            # Justified: talking to the router the user named (--host / credentials.json) is
            # the entire purpose of this CLI; the path is fixed by the driver or refused by
            # check_path, and nothing here runs server-side on behalf of a remote caller.
            with opener.open(req, timeout=self.timeout) as response:
                answered = True
                raw: bytes = response.read()
        except _UpgradeToHttps as exc:
            return self._after_upgrade(exc, request, upgraded, uncertain)
        except SafetyError as exc:
            if uncertain and redirect.post_answered:
                raise _unknown_post(
                    "the redirect target is blocked by the read path guard"
                ) from exc
            raise
        except urllib.error.HTTPError as exc:
            raise _http_error(exc, req, uncertain, redirect.post_answered) from exc
        except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as exc:
            raise _network_error(
                exc, self.base_url, uncertain, answered or redirect.post_answered
            ) from exc
        if request.kind == "write":
            self.sent.append(request)
        # Consumer firmware is not reliably UTF-8 (the Ubee's footers are Latin-1).
        return raw.decode("utf-8", errors="replace")

    def _after_upgrade(
        self, error: _UpgradeToHttps, request: HttpRequest, upgraded: bool, uncertain: bool
    ) -> str:
        if upgraded:
            raise NetworkError(
                what=f"{self.base_url} keeps redirecting to HTTPS", why=error.url, how=""
            ) from None
        parts = urllib.parse.urlsplit(error.url)
        self.base_url = f"https://{parts.netloc}"
        if uncertain:
            raise _unknown_post(
                "the router redirected to HTTPS; the body was not replayed"
            ) from None
        if request.method != "GET":
            raise RouterError(
                what="the router redirected a POST read to HTTPS",
                why="the request body was not replayed",
                how="use an explicit https:// host",
            ) from None
        return self._do(HttpRequest("GET", request.path, kind=request.kind), upgraded=True)


def _http_error(
    error: urllib.error.HTTPError,
    request: urllib.request.Request,
    uncertain: bool,
    post_answered: bool,
) -> RouterCliError:
    if uncertain and (post_answered or 300 <= error.code < 400):
        return _unknown_post("the redirect was refused or its follow-up failed")
    return RouterError(
        what=f"{request.get_method()} {request.full_url} answered HTTP {error.code}",
        why=str(error.reason),
        how="check the host and driver (`router detect`)",
    )


def _network_error(
    error: OSError | HTTPException, base_url: str, uncertain: bool, answered: bool
) -> RouterCliError:
    # urllib wraps connection and send failures; waiting for the response is not wrapped.
    if uncertain and (answered or not isinstance(error, urllib.error.URLError)):
        return _unknown_post("the router did not finish its answer")
    reason = getattr(error, "reason", error)
    return NetworkError(
        what=f"could not reach {base_url}",
        why=str(reason),
        how="check the router address (`--host`) and that this machine is on its LAN",
    )


@dataclass
class DryRunTransport:
    """Reads go to the router; writes are recorded and never sent."""

    inner: Transport
    recorded: list[HttpRequest] = field(default_factory=list)

    @property
    def base_url(self) -> str:
        return self.inner.base_url

    def get(self, path: str) -> str:
        return self.inner.get(path)

    def send(self, request: HttpRequest) -> str:
        if request.kind == "write":
            self.recorded.append(request)
            return ""
        return self.inner.send(request)


def render_requests(requests: list[HttpRequest], base_url: str, show_secrets: bool) -> str:
    """Human-readable wire format for a list of requests (used by --dry-run)."""
    blocks = []
    for req in requests:
        lines = [f"{req.method} {base_url}{req.path}"]
        if req.method != "GET":
            lines.append(f"Content-Type: {req.content_type}")
            lines.append("")
            if req.json_body is not None:
                lines.append(json.dumps(req.shown_json(show_secrets), indent=2))
            else:
                for key, value in req.shown_fields(show_secrets):
                    lines.append(f"  {key}={value}")
                lines.append("")
                lines.append(f"body: {req.shown_body(show_secrets)}")
        if req.note:
            lines.append(f"# {req.note}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)
