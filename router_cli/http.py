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
    Some routers (Xiaomi) answer ``http://`` with a redirect to ``https://`` on the same
    address and a self-signed certificate. ``HttpTransport`` follows exactly that upgrade
    (same host, http -> https) and from then on talks HTTPS to that host. A GET is replayed on
    the new base; a request with a body is NOT (the password it carries would be sent again on a
    redirect's say-so) unless the driver marked it ``replay_on_upgrade``: it fails with a
    ``NetworkError`` naming the ``https://`` address. Only a plain GET/HEAD with no body and no
    driver header is replayed unmarked: a header may carry a credential (``Authorization``) or a
    session path token (``Referer``), a body a password, a non-GET a write. A ``same_origin_only``
    request is never upgraded. An upgrade is accepted only from a chain that never left the
    router's own origin. Certificates
    of PRIVATE / link-local addresses are not verified (there is no CA for a router's LAN
    address); any other host is verified as usual.

REDIRECTS TO ANOTHER ORIGIN
    An origin is scheme + host + PORT. A redirect to another origin (and every later hop of that
    chain, even one that returns to the router's origin) is followed STATELESS: a plain GET
    carrying only the User-Agent. No ``Authorization``, ``Referer``, cookie or other driver
    header goes along, and nothing the other origin sets is stored. A request marked
    ``same_origin_only`` refuses such a redirect instead (a driver that takes the answer for the
    router's own must not read another origin's). From an unverified LAN HTTPS connection a
    redirect to a non-LAN HTTPS host is refused: the exemption is for LAN addresses only.

SESSION COOKIES (opt-in)
    Most supported firmware keeps its session elsewhere (the Ubee: nothing, the session is
    global; OpenWrt: the ubus session id in the body; Xiaomi: a token in the URL). A driver
    whose firmware keys its session on a cookie (Huawei ONTs) sets ``HttpTransport.cookies``
    to a ``CookieJar``; from then on every answer's Set-Cookie is kept and sent back. Left at
    ``None`` (the default) no cookie is ever stored or sent. The jar is bound to the origin the
    transport talks to (scheme, host and port): it is neither read nor written for any other
    origin, and an http -> https upgrade empties it. ``HttpRequest.headers`` adds plain request
    headers (a Referer the firmware checks, a REST API's Basic ``Authorization``); they never
    appear in dry-run output, so nothing there may be shown by ``to_dict`` or
    ``render_requests``, and none of them follows a redirect to another origin.

ERROR TEXT
    A URL in an error message goes through :func:`redact_url`: the query string and the known
    session segments (``;stok=...``, TP-Link's legacy path token, long hex segments) are cut out,
    whatever driver asked. ``HttpRequest.keep_error_body`` makes the body of an HTTP error answer
    available as ``HttpStatusError.body`` (a SOAP fault sent with HTTP 500); it is empty otherwise.
"""

from __future__ import annotations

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

from ._errors import NetworkError, RouterError, SafetyError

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

# What an HTTP error answer may hand a driver (``HttpRequest.keep_error_body``).
ERROR_BODY_LIMIT = 256 * 1024

_SESSION_SEGMENT = re.compile(
    r";stok=[^/?#;\s]*|/[A-Za-z]{16}(?=/userRpm/)|/[0-9A-Fa-f]{24,}(?=[/?#\s]|$)"
)
_QUERY = re.compile(r"(?<=\S)\?[^\s'\"<>]+")


def redact_url(text: str) -> str:
    """``text`` (a URL, a path, or a message that quotes one) without the parts that can carry a
    session: the query string and the known token path segments."""

    def segment(match: re.Match[str]) -> str:
        return ";stok=<session>" if match.group(0).startswith(";") else "/<session>"

    return _SESSION_SEGMENT.sub(segment, _QUERY.sub("?" + REDACTED, text))


class HttpStatusError(RouterError):
    """The router answered with an HTTP error status, and the answer carried headers a driver
    may need (Keenetic names its login challenge in the headers of a 401). Still a
    ``RouterError``: callers that do not care about the status catch it as before."""

    def __init__(
        self,
        what: str,
        why: str,
        how: str,
        status: int,
        headers: tuple[tuple[str, str], ...] = (),
        body: str = "",
    ) -> None:
        super().__init__(what, why, how)
        self.status = status
        # only when the request asked (``keep_error_body``); never shown in the error text
        self.body = body
        # header names lower-cased; repeated headers (Set-Cookie, WWW-Authenticate) kept
        self.headers = tuple((name.lower(), value) for name, value in headers)

    def header(self, name: str) -> str | None:
        """The first value of a response header, or None."""
        return next((v for n, v in self.headers if n == name.lower()), None)

    def header_all(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n == name.lower()]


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
    # A request with a body that a same-host http -> https redirect may re-send as it is.
    # Off by default: a login POST carries the password.
    replay_on_upgrade: bool = False
    # Refuse (rather than follow, stateless) a redirect to another origin.
    same_origin_only: bool = False
    # Keep the body of an HTTP error answer on ``HttpStatusError.body`` (a SOAP fault).
    keep_error_body: bool = False

    @property
    def content_type(self) -> str:
        if self.method == "GET" or (self.method == "DELETE" and not self.body()):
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
        if self.content_type:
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
    bare = _guarded_text(path)
    for word in DANGEROUS_PATH_WORDS:
        if allow_logout and word == "logout":
            continue
        if word in bare:
            raise SafetyError(
                what=f"refusing to request {redact_url(path)!r}",
                why=f"paths containing {word!r} can change router state on a plain GET",
                how="router-cli never fetches logout/reboot/reset/restore/upgrade/backup pages",
            )


def _authority(url: str) -> str:
    """``scheme://host:port`` of a URL, for error text (never the path, a query or userinfo)."""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"


def _guarded_text(path: str) -> str:
    """What the path guard matches: the path without query or fragment, percent-decoded until it
    stops changing (a gateway decodes ``/lo%67out.asp``), lower-cased. Not run through ``urlsplit``:
    ``//logout.asp`` would read as a host there."""
    text = path.split("#", 1)[0].split("?", 1)[0]
    for _ in range(16):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    return text.lower()


def normalize_base(host: str) -> str:
    host = host.strip().rstrip("/")
    if not host:
        return ""
    if "://" not in host:
        host = "http://" + host
    return host


def _header_pairs(exc: urllib.error.HTTPError) -> tuple[tuple[str, str], ...]:
    return tuple(exc.headers.items()) if exc.headers is not None else ()


def _error_body(exc: urllib.error.HTTPError, keep: bool) -> str:
    """The error answer's body when asked for; the answer is closed either way."""
    try:
        raw = exc.read(ERROR_BODY_LIMIT) if keep else b""
    except (OSError, HTTPException):  # a gateway that hangs up in the middle of the fault
        raw = b""
    finally:
        exc.close()
    return raw.decode("utf-8", errors="replace")


class _UpgradeToHttps(Exception):
    def __init__(self, url: str) -> None:
        super().__init__(url)
        self.url = url


Origin = tuple[str, str, int]


def _origin(url: str) -> Origin:
    """(scheme, host, port) of a URL, the default port filled in."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:  # an out-of-range port: an origin of its own that never matches
        port = -1
    # an IPv6 scope id (``fe80::1%LAN0``) is an interface NAME: its case matters
    address, percent, zone = (parts.hostname or "").partition("%")
    return (
        scheme,
        address.lower() + percent + zone,
        port or {"http": 80, "https": 443}.get(scheme, 0),
    )


@dataclass
class _Chain:
    """What one request (with its redirects) may carry. ``home`` is the origin the request was
    addressed to; once any hop has left it the chain is ``left`` for good: a later hop that
    happens to return to ``home`` is still stateless."""

    home: Origin | None = None
    left: bool = False
    same_origin_only: bool = False
    unverified_tls: bool = False  # the connection skips certificate checks (a LAN address)

    def permits_state(self, url: str) -> bool:
        return not self.left and self.home is not None and _origin(url) == self.home


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects as urllib does, except a same-host http -> https upgrade, which the
    transport handles itself (switching its base URL), and that a hop to another origin carries
    nothing of the original request but the User-Agent."""

    def __init__(self, chain: _Chain | None = None) -> None:
        self.chain = chain if chain is not None else _Chain()

    def http_error_302(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> Any:
        location = headers.get("location") or headers.get("uri") or ""
        try:
            urllib.parse.urlparse(location)  # urllib parses it first, and raises a bare ValueError
        except ValueError:  # an unmatched bracket in the authority: ``http://[fe80::1/``
            raise NetworkError(
                what=f"{_authority(req.full_url)} sent a malformed redirect",
                why="the address it names is not a valid URL",
                how="use the router's own address (`--host`)",
            ) from None
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if self.chain.home is None:
            self.chain.home = _origin(req.full_url)
        if old.scheme == "http" and new.scheme == "https" and old.hostname == new.hostname:
            raise _UpgradeToHttps(newurl)  # the transport decides; ``chain.left`` tells it how
        if _origin(newurl) != _origin(req.full_url) or self.chain.left:
            # a host (or another port of it) that sends us elsewhere (a LAN peer probed during
            # login discovery pointing at the gateway) may not make us GET a logout / reboot /
            # reset page there, nor may that host's own redirects once we are on it
            check_path(new.path)
        if _origin(newurl) != self.chain.home:
            self._refuse_foreign(old, new)
            self.chain.left = True
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and self.chain.left:
            # urllib copies every header to the new request (Authorization, a Referer carrying a
            # path token, a driver's session header): none of them may follow a redirect to
            # another host, port or scheme, nor any hop after one
            redirected.headers = {
                name: value
                for name, value in redirected.headers.items()
                if name.lower() == "user-agent"
            }
            redirected.unredirected_hdrs.clear()
        return redirected

    def _refuse_foreign(self, old: urllib.parse.SplitResult, new: urllib.parse.SplitResult) -> None:
        shown = _authority(old.geturl())
        if self.chain.same_origin_only:
            raise NetworkError(
                what=f"{shown} redirected to {new.hostname}",
                why="a redirect to another origin is not followed for this request",
                how="use the router's own address (`--host`)",
            )
        # urllib dials the percent-DECODED host name: judge that one
        dialed = urllib.parse.unquote(new.hostname or "")
        if self.chain.unverified_tls and new.scheme == "https" and not is_lan_host(dialed):
            raise NetworkError(
                what=f"{shown} redirected to {new.hostname}",
                why="that is not a LAN address, and this connection does not check certificates",
                how="use the router's own address (`--host`)",
            )


class _OriginCookies(urllib.request.HTTPCookieProcessor):
    """The cookie jar, for the origin the request was addressed to and nowhere else: not another
    port, not another scheme, not a hop after the chain left that origin."""

    def __init__(self, jar: CookieJar, chain: _Chain) -> None:
        super().__init__(jar)
        self.chain = chain

    def http_request(self, request: urllib.request.Request) -> urllib.request.Request:
        if self.chain.permits_state(request.full_url):
            return super().http_request(request)
        return request

    def http_response(self, request: urllib.request.Request, response: Any) -> Any:
        if self.chain.permits_state(request.full_url):
            return super().http_response(request, response)
        return response

    https_request = http_request
    https_response = http_response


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
    address, _, zone = text.partition("%")
    if zone and ":" not in address:  # a scope id belongs to an IPv6 literal only
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = (
            ip.ipv4_mapped
        )  # judged as the IPv4 address it is (older Pythons call all of it private)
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

    def get(self, path: str) -> str:
        check_path(path)
        return self._do(HttpRequest("GET", path))

    def send(self, request: HttpRequest) -> str:
        if request.method == "GET":
            check_path(request.path, allow_logout=request.kind == "logout")
        if request.kind == "write" and not self.allow_writes:
            raise SafetyError(
                what=f"refusing to send a write to {redact_url(request.path)}",
                why="this transport was opened read-only",
                how="this is a bug in router-cli: writes must go through the write plan",
            )
        return self._do(request)

    def _urllib_request(self, request: HttpRequest, url: str) -> urllib.request.Request:
        data = request.body() if request.method != "GET" else None
        if request.method == "DELETE" and not data:
            data = None  # urllib adds a form Content-Type to any body, even an empty one
        req = urllib.request.Request(url, data=data, method=request.method)
        req.add_header("User-Agent", self.user_agent)
        if self.host_header:
            req.add_header("Host", self.host_header)
        if data:  # a bodiless DELETE says no Content-Type
            req.add_header("Content-Type", request.content_type)
        for name, value in request.headers:
            req.add_header(name, value)
        return req

    def _opener(self, url: str, chain: _Chain) -> urllib.request.OpenerDirector:
        # With a forced Host header a redirect would name that host (``https://localhost/``):
        # never followed, it surfaces as an HTTP error instead.
        handlers: list[urllib.request.BaseHandler] = [
            _NoRedirectHandler() if self.host_header else _RedirectHandler(chain)
        ]
        ctx = lan_tls_context(url)
        if ctx is not None:
            chain.unverified_tls = True
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if self.cookies is not None:
            handlers.append(_OriginCookies(self.cookies, chain))
        return urllib.request.build_opener(*handlers)

    def _upgrade_base(
        self, exc: _UpgradeToHttps, url: str, request: HttpRequest, upgraded: bool, left: bool
    ) -> str:
        """The HTTPS base URL a same-host http -> https redirect names. Only the request's own
        upgrade on its own host is replayed, and only a request that carries no body (or that the
        driver marked); a chain that left the host or origin, or that went https -> http -> https,
        must not re-send the original request (and its headers)."""
        if upgraded:
            raise NetworkError(
                what=f"{self.base_url} keeps redirecting to HTTPS", why=redact_url(exc.url), how=""
            ) from None
        parts = urllib.parse.urlsplit(exc.url)
        origin = urllib.parse.urlsplit(url)
        if parts.hostname != origin.hostname or origin.scheme != "http" or left:
            raise NetworkError(
                what=f"{self.base_url} redirected to {parts.hostname}",
                why="a redirect to another host is not followed",
                how="use the router's own address (`--host`)",
            ) from None
        try:
            port = parts.port
        except ValueError:
            raise NetworkError(
                what=f"{self.base_url} redirected to HTTPS",
                why="the redirect names an invalid port",
                how="use the router's own address (`--host`)",
            ) from None
        # built from the host we dialled and the validated port, never from the Location's text
        host = origin.hostname or ""
        authority = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
        carries_state = (
            request.method not in ("GET", "HEAD") or bool(request.body()) or bool(request.headers)
        )
        if request.same_origin_only or (carries_state and not request.replay_on_upgrade):
            raise NetworkError(
                what=f"{self.base_url} answered {request.method} {redact_url(request.path)} "
                "with a redirect to HTTPS",
                why=(
                    "this request is not sent to another origin"
                    if request.same_origin_only
                    else "the request carries credentials or changes state and was not re-sent"
                ),
                how=f"use the router's https:// address (`--host https://{authority}`)",
            ) from None
        return f"https://{authority}"

    def _do(self, request: HttpRequest, upgraded: bool = False) -> str:
        url = self.base_url + request.path
        req = self._urllib_request(request, url)
        chain = _Chain(home=_origin(url), same_origin_only=request.same_origin_only)
        opener = self._opener(url, chain)
        try:
            # codeql[py/full-ssrf]
            # Justified: talking to the router the user named (--host / credentials.json) is
            # the entire purpose of this CLI; the path is fixed by the driver or refused by
            # check_path, and nothing here runs server-side on behalf of a remote caller.
            with opener.open(req, timeout=self.timeout) as response:
                raw: bytes = response.read()
        except _UpgradeToHttps as exc:
            self.base_url = self._upgrade_base(exc, url, request, upgraded, chain.left)
            if self.cookies is not None:
                self.cookies.clear()  # set over http: not the https origin's
            return self._do(request, upgraded=True)
        except urllib.error.HTTPError as exc:
            raise HttpStatusError(
                what=f"{request.method} {redact_url(url)} answered HTTP {exc.code}",
                why=redact_url(str(exc.reason)),
                how="check the host and driver (`router detect`)",
                status=exc.code,
                headers=_header_pairs(exc),
                body=_error_body(exc, request.keep_error_body),
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as exc:
            # a gateway that drops the connection mid-answer is unreachable, not a traceback
            reason = getattr(exc, "reason", exc)
            raise NetworkError(
                what=f"could not reach {self.base_url}",
                why=redact_url(str(reason)),
                how="check the router address (`--host`) and that this machine is on its LAN",
            ) from exc
        if request.kind == "write":
            self.sent.append(request)
        # Consumer firmware is not reliably UTF-8 (the Ubee's footers are Latin-1).
        return raw.decode("utf-8", errors="replace")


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
        if req.content_type:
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
