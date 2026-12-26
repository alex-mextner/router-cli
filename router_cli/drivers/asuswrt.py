"""asuswrt — ASUS routers on stock ASUSWRT or Asuswrt-Merlin, through the web UI's own endpoints.

WHAT IS VERIFIED, AND WHAT IS NOT
    NOTHING here was run against a router: no ASUS device was available. The shapes follow the
    vendor's own web UI (the public Asuswrt-Merlin sources of ``Main_Login.asp`` and
    ``Advanced_DHCP_Content.asp``) and what third-party clients publish about ``appGet.cgi``
    (the ``asuswrt-api`` and ``asusrouter`` projects; this module is a reimplementation, no code
    is copied). The tests prove the parsers and request shapes against synthetic fixtures, not
    the firmware.

DETECTION (GET-only, no login)
    ``GET /Main_Login.asp``. The page is recognised by the login form's own names:
    ``login_authorization`` + ``login_passwd`` and one of the two login endpoints. The model is
    the page's ``prod_madelName`` block (or the ``productid`` the page prints). The ``Server:
    httpd`` header and the AiCloud banner are not seen through ``Transport`` (it returns bodies
    only), so they are not used. The page also embeds the login state (``login_error_info()``:
    ``error_status``, ``error_num``, ``lock_time``), which ``preflight`` reads.

THE LOGIN: TWO FLOWS, CHOSEN BY THE LOGIN PAGE
    legacy (older firmware)  ``POST /login.cgi``, ``login_authorization = base64(user:password)``
    v2 (current firmware)    ``POST /get_Nonce.cgi`` ``{"id": <random>}`` -> ``{"nonce": ..}``,
                             then ``POST /login_v2.cgi`` with ``login_authorization =
                             sha256("user:nonce:password:cnonce")``, ``id``, ``cnonce``
    The answer carries an ``asus_token`` (JSON field and/or ``Set-Cookie``); that cookie is the
    session, so the driver keeps a ``CookieJar`` on the transport. Requests send the ASUS app's
    ``asusrouter-`` User-Agent (which makes the firmware answer JSON) and a ``Referer`` (the
    firmware refuses a POST without one: ``error_status`` 4/5/6).

THE LOCKOUT, AND WHY THE FLOW IS NEVER GUESSED
    The firmware counts bad logins: from the second one it demands a CAPTCHA, the 5th locks the
    login for a while (``error_status`` 7), the 10th locks it until a factory reset (11). A
    legacy login sent to a v2 router is counted as a bad one, so the flow is read from the login
    page first and never guessed. Each password gets ONE login attempt and is never resent
    automatically; ``router login`` asks again after a rejection only while ``preflight`` (run
    before every new prompt) allows another attempt. It refuses a login that is locked, shows a
    CAPTCHA (``error_num >= 2``), is blocked by another signed-in admin (9) or warns that one
    more failure locks it.

SESSION HYGIENE
    The firmware allows one admin session per login; ``end_session`` signs out the session this
    driver opened (``GET /Logout.asp``, a ``kind="logout"`` request) and never another's.
    A session the router ended is replaced by ONE new login per run (not per read); a login that
    failed part-way signs out whatever session it may have opened; a login page that goes back
    to the legacy flow after the nonce-based one was seen is refused. "Seen" includes the flow
    stored with the login (``login_flow`` / ``pin_flow``; ``router login`` stores it), so a fresh
    driver, a later command and ``router login --check`` refuse a downgrade too. Every refusal
    to send a login (a lock, a CAPTCHA, the downgrade) is a ``LoginRefusedError``.

MODULES
    ``asuswrt_login`` (the login page and answer shapes), ``asuswrt_dhcp`` (the static DHCP list
    as data and the Advanced_DHCP form fill), ``asuswrt_values`` (how the firmware prints
    values) are pure; this module does the I/O.

READS (``POST /appGet.cgi``, ``hook=<call>;<call>``, kind ``read``)
    ``nvram_get(<var>)``  -> ``{"<var>": "<value>"}`` (product, firmware, MACs, radios, WAN,
                             ``dhcp_staticlist``), ``uptime()`` (``... (N secs since boot)``),
                             ``get_clientlist()`` (every client the router knows, online or not).
    nvram strings are HTML-escaped by the firmware (``<`` as ``&#60``), so they are unescaped.

WRITES: static DHCP only
    ``plan_reserve`` / ``plan_unreserve`` rebuild ``dhcp_staticlist`` from the live value and
    submit the same form the Advanced_DHCP page does (``POST /start_apply.htm``,
    ``action_mode=apply_new``, ``action_script=restart_dnsmasq``). The field names come from
    that page's source; the plan is marked ``verified=False`` (never seen on a device).
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import string
from http.cookiejar import Cookie, CookieJar
from typing import Any, ClassVar
from urllib.parse import urlsplit

from .. import htmlform
from .._errors import (
    LoginRefusedError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UsageError,
    internal,
)
from ..http import HttpRequest, HttpTransport, Transport
from ..models import (
    Device,
    Lease,
    Reservation,
    RouterInfo,
    Status,
    WanInfo,
    format_uptime,
    normalize_mac,
    validate_ipv4,
)
from .asuswrt_dhcp import (
    FORM_FACTS,
    MAX_STATIC_COLUMNS,
    STATIC_KEYS,
    StaticEntry,
    StaticState,
    check_reservation_address,
    check_reservation_request,
    enabled_flag,
    fill_form,
    list_problems,
    parse_static_list,
    render_static_list,
    reserved_row,
    uncarried_fields,
    write_problems,
)
from .asuswrt_login import (
    BAD_CREDENTIALS,
    CAPTCHA,
    LOCKED_OUT,
    OTHER_ADMIN,
    REFERER_REFUSED,
    SESSION_LOST,
    TRY_AGAIN,
    LoginPage,
    answer_status,
    is_login_answer,
    json_object,
    parse_login_page,
)
from .asuswrt_values import (
    as_int,
    clean_text,
    connected_seconds,
    firmware_version,
    ipv4_or_none,
    mac_or_none,
    uptime_of,
)
from .base import BaseDriver, Capability, Deferred, WritePlan

LOGIN_PAGE = "/Main_Login.asp"
LEGACY_LOGIN = "/login.cgi"
NONCE_PATH = "/get_Nonce.cgi"
V2_LOGIN = "/login_v2.cgi"
HOOK_PATH = "/appGet.cgi"
LOGOUT_PATH = "/Logout.asp"
APPLY_PATH = "/start_apply.htm"
DHCP_PAGE = "Advanced_DHCP_Content.asp"
TOKEN_COOKIE = "asus_token"
# The ASUS app's own shape; with it the firmware answers login and hook calls in JSON.
USER_AGENT = "asusrouter-Linux-DUTUtil-1.0.0.1-1"
MAX_ATTEMPTS_BEFORE_CAPTCHA = 2

_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,256}")
# a complete (closed) asus_token value inside an answer that is not valid JSON as a whole
_ANSWER_TOKEN_RE = re.compile(r'"asus_token"\s*:\s*"([^"]*)"')

RADIO_UNITS = range(4)
# wl<N>_nband: the radio's band (Broadcom numbering: 1 = 5 GHz, 2 = 2.4 GHz, 4 = 6 GHz)
_BAND_OF_NBAND = {"1": "5GHz", "2": "2.4GHz", "4": "6GHz"}
# get_clientlist isWL: how the client is attached (0 = wired)
_BAND_OF_ISWL = {"1": "2.4GHz", "2": "5GHz", "3": "5GHz-2", "4": "6GHz"}

_IDENTITY_KEYS = (
    "productid",
    "odmpid",
    "model",
    "firmver",
    "buildno",
    "extendno",
    "serial_no",
    "lan_hwaddr",
    "label_mac",
    "wan0_hwaddr",
    "lan_ipaddr",
    "lan_netmask",
)
_RADIO_FIELDS = ("hwaddr", "ssid", "channel", "nband", "radio")
_WAN_KEYS = (
    "wan0_ipaddr",
    "wan0_netmask",
    "wan0_gateway",
    "wan0_dns",
    "wan0_lease",
    "wan0_proto",
    "wan0_state_t",
)
_RADIO_KEYS = tuple(f"wl{u}_{f}" for u in RADIO_UNITS for f in _RADIO_FIELDS)


_PORT_RE = re.compile(r":\d+$")
_IPV4_TAIL_RE = re.compile(r"\.\d+$")


def _cookie_host(base_url: str) -> str:
    """The host ``http.cookiejar`` matches a cookie against (its ``eff_request_host``): the
    netloc without port, lower case, and ``.local`` appended to a name with no dot — which
    includes a bracketed IPv6 address (``[fd00::1].local``)."""
    host = _PORT_RE.sub("", urlsplit(base_url).netloc.rpartition("@")[2]).lower()
    return host if "." in host or _IPV4_TAIL_RE.search(host) else f"{host}.local"


def _random_text(length: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class AsusWRT(BaseDriver):
    name: ClassVar[str] = "asuswrt"
    title: ClassVar[str] = "ASUS routers (ASUSWRT / Asuswrt-Merlin web UI)"
    vendor: ClassVar[str] = "ASUS"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.RESERVE,
            Capability.LOGIN,
        }
    )
    # Only current firmware has a name column in the static list; `router reserve` keeps the
    # name as an inventory alias too, so older firmware does not lose it.
    reservation_names: ClassVar[bool] = False
    notes: ClassVar[list[str]] = [
        "verified against fixtures only; no ASUS router was available while writing it",
        "the login flow (legacy login.cgi or nonce-based login_v2.cgi) is read from the login "
        "page and each password is sent once; the firmware demands a CAPTCHA after 2 bad logins "
        "and locks after 5 and 10, so router-cli stops before that",
        "one admin session per login: router-cli signs out of the session it opened; a browser "
        "that is signed in can block the login (error 9)",
        "reads: POST /appGet.cgi hooks (nvram_get, uptime, get_clientlist); static DHCP writes "
        "(POST /start_apply.htm) follow the web UI's form and are unverified",
        "login: `router login --driver asuswrt --host <host>` (user is usually admin)",
    ]

    def __init__(self, transport: Transport, credentials: Any = None) -> None:
        super().__init__(transport, credentials)
        self._opened_session = False
        self._login_rejected = False
        self._password_sent = False
        self._relogin_used = False
        self._login_sent = False
        self._flows_seen: set[str] = set()
        self._login_flow = ""
        if isinstance(transport, HttpTransport) and transport.cookies is None:
            transport.cookies = CookieJar()

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        try:
            text = transport.get(LOGIN_PAGE)
        except RouterError:
            return None
        page = parse_login_page(text)
        if page is None:
            return None
        return page.model or "ASUSWRT router"

    # ── session ──────────────────────────────────────────────────────────────
    def _jar(self) -> CookieJar:
        jar = getattr(self.transport, "cookies", None)
        if not isinstance(jar, CookieJar):
            internal("the ASUSWRT driver needs a transport that can hold a session cookie")
        return jar

    def _cookie_token(self) -> str | None:
        for cookie in self._jar():
            if cookie.name == TOKEN_COOKIE and cookie.value:
                return cookie.value
        return None

    def _seed_token(self, token: str) -> None:
        self._jar().set_cookie(
            Cookie(
                version=0,
                name=TOKEN_COOKIE,
                value=token,
                port=None,
                port_specified=False,
                domain=_cookie_host(self.host),
                domain_specified=False,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=self.host.startswith("https://"),
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
            )
        )

    def _headers(self, page: str = LOGIN_PAGE) -> tuple[tuple[str, str], ...]:
        return (("User-Agent", USER_AGENT), ("Referer", f"{self.host}/{page.lstrip('/')}"))

    def _login_page(self) -> LoginPage:
        page = parse_login_page(self.transport.get(LOGIN_PAGE))
        if page is None:
            raise RouterError(
                what=f"{self.host}{LOGIN_PAGE} is not an ASUSWRT login page",
                why="no login_authorization form of ASUS's web UI",
                how="check the host and driver (`router detect`)",
            )
        self._flows_seen.add(page.flow)
        return page

    def _check_login_page(self, page: LoginPage) -> None:
        """Refuse a login that cannot work or that the firmware would count against a lock."""
        if not page.state_known:
            raise LoginRefusedError(
                what="not logging in to the ASUS router: its login state is unreadable",
                why="the page's login_error_info() is missing or not JSON, so a lock or a "
                "CAPTCHA could not be ruled out",
                how="log in once in a browser; report the firmware (`router detect --json`)",
            )
        if page.flow == "legacy" and "v2" in self._flows_seen:
            raise LoginRefusedError(
                what="not logging in to the ASUS router: its login page went back to the "
                "weaker flow",
                why="the nonce-based login was seen on this address (by this run, or when the "
                "login was stored); the legacy login sends the password as reversible base64, "
                "and another device may now be answering",
                how="check what answers at this address (`router detect`), then `router login`",
            )
        if page.error_status == LOCKED_OUT:
            raise LoginRefusedError(
                what="the ASUS router has locked its login for good",
                why="10 bad logins; ASUSWRT then waits for a factory reset",
                how="reset the router with its hardware button; router-cli cannot unlock it",
            )
        if page.error_status == TRY_AGAIN:
            raise LoginRefusedError(
                what="the ASUS router has locked its login for now",
                why=f"too many bad logins; {page.lock_time_s} s of the lock are left",
                how="wait for the lock to end, then `router login`; do not retry meanwhile",
            )
        if page.error_status == CAPTCHA:
            raise LoginRefusedError(
                what="the ASUS router asks for a CAPTCHA",
                why="its login page reports error 10; router-cli cannot solve a CAPTCHA",
                how="log in once in a browser and solve it, then `router login`",
            )
        if page.error_status == OTHER_ADMIN:
            raise LoginRefusedError(
                what="the ASUS router refuses a new login",
                why="another client is signed in to its admin pages",
                how="sign out there (or wait for its session to expire), then `router login`",
            )
        if page.error_num >= MAX_ATTEMPTS_BEFORE_CAPTCHA or page.lock_warning:
            raise LoginRefusedError(
                what="not logging in to the ASUS router: its login counts bad attempts",
                why=f"{page.error_num} bad logins are on record; the page now asks for a CAPTCHA "
                "and one more failure moves it toward a lock",
                how="log in once in a browser (that resets the counter), then `router login`",
            )

    def preflight(self) -> str | None:
        page = self._login_page()
        self._check_login_page(page)
        return (
            f"{self.vendor} {page.model or 'router'}: {page.flow} login; the router locks its "
            "login after repeated bad attempts, router-cli tries each password once and asks "
            "again after a rejection only while the router allows another attempt"
        )

    def pin_flow(self, flow: str) -> None:
        if flow in ("legacy", "v2"):
            self._flows_seen.add(flow)

    def login_flow(self) -> str:
        return self._login_flow

    def login(self, user: str, password: str) -> None:
        self._password_sent = False
        try:
            self._login(user, password)
        except RouterCliError:
            # Once a password-bearing POST went out its outcome is unknown or bad (a lost
            # answer may still have counted): this run does not send it again by itself.
            if self._password_sent:
                self._login_rejected = True
            raise
        self._login_rejected = False

    def _login(self, user: str, password: str) -> None:
        page = self._login_page()
        self._check_login_page(page)
        self._jar().clear()
        self._password_sent = True
        self._login_sent = True
        try:
            if page.flow == "v2":
                text = self._send_v2(user, password)
            else:
                text = self.transport.send(
                    HttpRequest(
                        "POST",
                        LEGACY_LOGIN,
                        kind="login",
                        fields=(
                            (
                                "login_authorization",
                                base64.b64encode(f"{user}:{password}".encode()).decode(),
                            ),
                        ),
                        secret_fields=frozenset({"login_authorization"}),
                        headers=self._headers(),
                    )
                )
        except RouterCliError as exc:
            # the router may have opened a session whose answer never arrived whole
            self._sign_out_unconfirmed("")
            if not isinstance(exc, RouterError):
                raise
            raise NotLoggedInError(
                what="the ASUS router refused the login request",
                why=exc.what,
                how="check the host and driver (`router detect`)",
            ) from exc
        self._finish_login(text, page)
        self._login_flow = page.flow

    def _sign_out_unconfirmed(self, answer: str) -> bool:
        """Close the session a failed login may have opened: the one its cookie names or, when
        the answer was cut short, the whole ``asus_token`` it still carried. A token that was
        cut inside is no token: the router times that session out by itself."""
        if self._cookie_token() is None:
            found = _ANSWER_TOKEN_RE.search(answer)
            if found is None or not _TOKEN_RE.fullmatch(found.group(1)):
                return False
            self._seed_token(found.group(1))
        self._opened_session = True
        self.end_session()
        return True

    def _send_v2(self, user: str, password: str) -> str:
        request_id = _random_text(10)
        nonce_text = self.transport.send(
            HttpRequest(
                "POST",
                NONCE_PATH,
                kind="login",
                json_body={"id": request_id},
                headers=self._headers(),
            )
        )
        nonce = (json_object(nonce_text) or {}).get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise RouterError(
                what="the ASUS router gave no login nonce",
                why=f"{NONCE_PATH} answered {nonce_text[:80]!r}",
                how="check the host and driver (`router detect`)",
            )
        cnonce = _random_text(32)
        proof = hashlib.sha256(f"{user}:{nonce}:{password}:{cnonce}".encode()).hexdigest()
        return self.transport.send(
            HttpRequest(
                "POST",
                V2_LOGIN,
                kind="login",
                fields=(
                    ("group_id", ""),
                    ("action_mode", ""),
                    ("action_script", ""),
                    ("action_wait", "5"),
                    ("current_page", "Main_Login.asp"),
                    ("next_page", ""),
                    ("login_authorization", proof),
                    ("id", request_id),
                    ("cnonce", cnonce),
                    ("login_captcha", ""),
                ),
                secret_fields=frozenset({"login_authorization", "cnonce"}),
                headers=self._headers(),
            )
        )

    def _finish_login(self, text: str, before: LoginPage) -> None:
        status, answer = answer_status(text)
        data = answer or {}
        if status not in (None, 0):
            self._sign_out_unconfirmed(text)
            raise self._login_error(status, data)
        token = data.get(TOKEN_COOKIE)
        if token is not None and not (isinstance(token, str) and _TOKEN_RE.fullmatch(token)):
            if self._cookie_token() is not None:  # the answer's own cookie opened a session
                self._opened_session = True
                self.end_session()
            raise NotLoggedInError(
                what="the ASUS router's login answer carries a malformed token",
                why="asus_token is not a plain token string",
                how="report the model (`router detect --json`)",
            )
        if token:
            self._seed_token(token)
        if self._cookie_token() is None:
            if self._sign_out_unconfirmed(text):
                raise NotLoggedInError(
                    what="the ASUS router's login answer was cut short",
                    why="it carried a session token without the rest of its answer; that "
                    "session was signed out again, and the password may have been accepted",
                    how="run `router login` again; router-cli does not retry by itself",
                )
            raise self._rejected(before)
        self._opened_session = True
        # A token the client will not send back (a cookie scoped away from /appGet.cgi) would
        # be stored as a working login: one harmless read proves the session before it is kept.
        try:
            status, answer, _ = self._post_hook("uptime()")
        except RouterCliError:
            self.end_session()  # the proof never came back: the session it was for is closed
            raise
        if status not in (None, 0) or not answer or "uptime" not in answer:
            # the router did open a session (the proof may merely not have carried its cookie):
            # sign out of it
            self.end_session()
            raise NotLoggedInError(
                what="the ASUS router gave a token it does not accept",
                why="the first read after the login was refused or not answered",
                how="report the model (`router detect --json`) if the password is right",
            )

    def _login_error(self, status: int | None, data: dict[str, Any]) -> RouterCliError:
        wait = as_int(data.get("remaining_lock_time")) or as_int(data.get("lock_time")) or 0
        if status == BAD_CREDENTIALS:
            return NotLoggedInError(
                what="the ASUS router rejected the login",
                why="wrong user name or password (error 3); the router counts this",
                how="check the user (usually admin) and password; a typed password is asked "
                "again without resending the rejected one, while the router allows it",
            )
        if status == TRY_AGAIN:
            return NotLoggedInError(
                what="the ASUS router has locked its login for now",
                why=f"too many bad logins; try again in {wait} s",
                how="wait for the lock to end, then `router login`",
            )
        if status == CAPTCHA:
            return NotLoggedInError(
                what="the ASUS router asks for a CAPTCHA",
                why="it counted bad or legacy-flow logins (error 10)",
                how="log in once in a browser and solve it, then `router login`",
            )
        if status == LOCKED_OUT:
            return NotLoggedInError(
                what="the ASUS router has locked its login for good",
                why="10 bad logins (error 11)",
                how="reset the router with its hardware button",
            )
        if status == OTHER_ADMIN:
            return NotLoggedInError(
                what="the ASUS router refuses a new login",
                why="another client is signed in (error 9)",
                how="sign out there, then `router login`",
            )
        return NotLoggedInError(
            what="the ASUS router rejected the login",
            why=f"error_status {status}",
            how="report the model (`router detect --json`) if the password is right",
        )

    def _rejected(self, before: LoginPage) -> RouterCliError:
        how = (
            "check the user (usually admin) and password; a typed password is asked again "
            "without resending the rejected one, while the router allows it"
        )
        try:
            after = self._login_page()
        except RouterCliError:
            return NotLoggedInError(
                what="the ASUS router rejected the login", why="it set no asus_token", how=how
            )
        if after.error_num > before.error_num:
            why = f"no asus_token; the router now counts {after.error_num} bad logins"
        else:
            why = "no asus_token, and the router's counter did not move"
            how += (
                ". If the password is right, this firmware answers differently from the known flows"
            )
        return NotLoggedInError(what="the ASUS router rejected the login", why=why, how=how)

    def session_active(self) -> bool:
        return self._cookie_token() is not None

    def end_session(self) -> bool:
        if not self._opened_session:
            return False
        self._opened_session = False
        try:
            self.transport.send(
                HttpRequest("GET", LOGOUT_PATH, kind="logout", headers=self._headers())
            )
        except RouterCliError:
            return False  # best effort: the router times the session out by itself
        finally:
            self._jar().clear()
        return True

    def _ensure_session(self) -> None:
        """A session to read with: the one held, else the run's first login from the stored
        credentials, else ONE replacement for a session that ended (never a third login)."""
        if self._cookie_token() is not None:
            return
        if self._login_rejected:
            raise NotLoggedInError(
                what="not logging in to the ASUS router again",
                why="a login already failed in this run, and each bad attempt moves the router "
                "toward a CAPTCHA and a lock",
                how=f"fix it with `router login --driver {self.name} --host {self.bare_host}`",
            )
        replacing = self._login_sent
        if replacing and self._relogin_used:
            raise NotLoggedInError(
                what="the ASUS router ended the admin session",
                why="this run already logged in and replaced a lost session once; each "
                "login is a chance for the router to count a failure",
                how="try again; if it repeats another client may be signing in as admin",
            )
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no active admin session on the ASUS router",
                why="its hooks need a login and no credentials are stored",
                how=f"run `router login --driver {self.name} --host {self.bare_host}`",
            )
        try:
            self.login(*creds)
        finally:
            # the replacement is spent once a password went out, not by a refusal before it
            if replacing and self._password_sent:
                self._relogin_used = True

    # ── hooks ────────────────────────────────────────────────────────────────
    def _post_hook(self, hook: str) -> tuple[int | None, dict[str, Any] | None, str]:
        """One ``appGet.cgi`` call with the current session: (error_status, JSON, raw text)."""
        text = self.transport.send(
            HttpRequest(
                "POST",
                HOOK_PATH,
                kind="read",
                fields=(("hook", hook),),
                headers=self._headers("index.asp"),
            )
        )
        status, data = answer_status(text)
        return status, data, text

    def _hook(self, hook: str) -> dict[str, Any]:
        """One authenticated ``appGet.cgi`` call. A session the router ended is replaced by
        ONE new login per run (not per read)."""
        self._ensure_session()
        status, data, text = self._post_hook(hook)
        if self._session_lost(status, data, text):
            self._jar().clear()
            if not self._relogin_used:
                self._ensure_session()  # the run's one replacement login
                status, data, text = self._post_hook(hook)
                if self._session_lost(status, data, text):
                    self._jar().clear()
                else:
                    return self._hook_answer(status, data, text)
            raise NotLoggedInError(
                what="the ASUS router ended the admin session",
                why=f"{HOOK_PATH} answered error_status {status}"
                if status is not None
                else f"{HOOK_PATH} answered its login page",
                how="try again; if it repeats another client may be signing in as admin",
            )
        return self._hook_answer(status, data, text)

    @staticmethod
    def _session_lost(status: int | None, data: dict[str, Any] | None, text: str) -> bool:
        return status in SESSION_LOST or (data is None and is_login_answer(text))

    def _hook_answer(
        self, status: int | None, data: dict[str, Any] | None, text: str
    ) -> dict[str, Any]:
        """The JSON of a hook answer that is not a lost session, or the diagnosed error."""
        if status in REFERER_REFUSED:
            raise RouterError(
                what="the ASUS router refused the request's Referer",
                why=f"error_status {status}",
                how="report the model (`router detect --json`)",
            )
        if status not in (None, 0):
            raise self._login_error(status, data or {})
        if not data:
            raise RouterError(
                what=f"{HOOK_PATH} did not answer JSON",
                why=text[:80],
                how="is this an ASUSWRT router? try `router detect`",
            )
        return data

    def _query(self, keys: tuple[str, ...], *calls: str) -> dict[str, Any]:
        hook = ";".join([f"nvram_get({k})" for k in keys] + list(calls))
        return self._hook(hook)

    # ── reads ────────────────────────────────────────────────────────────────
    @staticmethod
    def _strings(data: dict[str, Any], keys: tuple[str, ...]) -> dict[str, str]:
        return {k: clean_text(data.get(k)) for k in keys}

    def _radios(self, facts: dict[str, str]) -> list[dict[str, Any]]:
        radios: list[dict[str, Any]] = []
        seen_5g = 0
        for unit in RADIO_UNITS:
            mac = mac_or_none(facts.get(f"wl{unit}_hwaddr", ""))
            if mac is None:
                continue
            band = _BAND_OF_NBAND.get(facts.get(f"wl{unit}_nband", ""), "")
            if band == "5GHz":
                seen_5g += 1
                if seen_5g > 1:
                    band = "5GHz-2"
            radios.append(
                {
                    "unit": unit,
                    "band": band or None,
                    "mac": mac,
                    "ssid": facts.get(f"wl{unit}_ssid") or None,
                    "channel": as_int(facts.get(f"wl{unit}_channel")),
                    "enabled": facts.get(f"wl{unit}_radio") == "1",
                }
            )
        return radios

    def _info_from(self, facts: dict[str, str], radios: list[dict[str, Any]]) -> RouterInfo:
        macs: list[str] = []
        for value in (
            facts.get("lan_hwaddr", ""),
            facts.get("label_mac", ""),
            facts.get("wan0_hwaddr", ""),
        ):
            mac = mac_or_none(value)
            if mac and mac not in macs:
                macs.append(mac)
        for radio in radios:
            if radio["mac"] not in macs:
                macs.append(radio["mac"])
        retail = facts.get("odmpid", "")
        board = facts.get("productid") or facts.get("model", "")
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=retail or board,
            vendor=self.vendor,
            firmware=firmware_version(facts),
            hardware=board if retail and retail != board else "",
            serial=facts.get("serial_no", ""),
            macs=macs,
        )

    def info(self) -> RouterInfo:
        keys = _IDENTITY_KEYS + _RADIO_KEYS
        facts = self._strings(self._query(keys), keys)
        return self._info_from(facts, self._radios(facts))

    def uptime_s(self) -> int | None:
        return uptime_of(self._hook("uptime()"))

    def status(self) -> Status:
        keys = _IDENTITY_KEYS + _RADIO_KEYS + _WAN_KEYS
        data = self._query(keys, "uptime()")
        facts = self._strings(data, keys)
        radios = self._radios(facts)
        uptime = uptime_of(data)
        lease = as_int(facts.get("wan0_lease"))
        wan = WanInfo(
            ipv4=facts.get("wan0_ipaddr") or None,
            netmask=facts.get("wan0_netmask") or None,
            gateway=facts.get("wan0_gateway") or None,
            dns=facts.get("wan0_dns", "").split(),
            mac=mac_or_none(facts.get("wan0_hwaddr", "")),
            lease_time_s=lease if lease else None,
        )
        return Status(
            router=self._info_from(facts, radios),
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            wan=wan,
            lan_ip=facts.get("lan_ipaddr") or None,
            extra={
                "wan_proto": facts.get("wan0_proto") or None,
                "wan_connected": facts.get("wan0_state_t") == "2",
                "radios": radios,
            },
        )

    def _client_rows(self) -> list[dict[str, Any]]:
        listing = self._hook("get_clientlist()").get("get_clientlist")
        if not isinstance(listing, dict):
            raise RouterError(
                what="the ASUS router's client list is not what appGet.cgi documents",
                why=f"get_clientlist is {type(listing).__name__}",
                how="report the firmware (`router detect --json`)",
            )
        rows = []
        for key, row in listing.items():
            if isinstance(row, dict) and key not in ("maclist", "ClientAPILevel"):
                rows.append({"mac": key, **row} if "mac" not in row else row)
        return rows

    def devices(self) -> list[Device]:
        """The clients that are connected now. The router also remembers clients that are
        gone (``isOnline`` 0); like every other driver, those are not "devices" here."""
        devices: list[Device] = []
        for row in self._client_rows():
            mac = mac_or_none(clean_text(row.get("mac")))
            if (
                mac is None
                or str(row.get("isAiBoard")) == "1"  # AiBoard: the router itself
                or str(row.get("isOnline")) != "1"
            ):
                continue
            iswl = str(row.get("isWL", "0"))
            wireless = iswl in _BAND_OF_ISWL
            rssi = as_int(row.get("rssi")) if wireless else None
            devices.append(
                Device(
                    mac=mac,
                    ip=ipv4_or_none(clean_text(row.get("ip"))),
                    hostname=clean_text(row.get("nickName")) or clean_text(row.get("name")) or None,
                    interface="wifi" if wireless else "lan",
                    band=_BAND_OF_ISWL.get(iswl),
                    rssi_dbm=rssi if rssi else None,
                    online=True,
                    connected_s=connected_seconds(clean_text(row.get("wlConnectTime"))),
                    static_ip=clean_text(row.get("ipMethod")).lower() == "static",
                )
            )
        return devices

    def _static_state(self, for_write: bool = False) -> StaticState:
        """The static DHCP list. For a write the live value must be complete and lossless: a
        missing ``dhcp_staticlist``, a row that does not parse, a row with columns this driver
        would drop, or an unknown enable flag would make the plan erase or change what the
        user did not ask to change. The form page is fetched BEFORE the list, so a row another
        admin adds while the page loads is in the list the plan is built from."""
        page = ""
        if for_write:
            self._ensure_session()
            page = self._dhcp_page()
        data = self._query(STATIC_KEYS)
        absent = [
            k for k in ("dhcp_staticlist", "dhcp_static_x") if not isinstance(data.get(k), str)
        ]
        if absent:
            raise RouterError(
                what="the ASUS router's answer has no DHCP reservation list",
                why=f"{', '.join(absent)} missing from the appGet.cgi answer",
                how="try again; report the firmware (`router detect --json`) if it repeats",
            )
        facts = self._strings(data, STATIC_KEYS)
        raw_list = str(data["dhcp_staticlist"])
        raw_names = data.get("dhcp_hostnames")
        entries = parse_static_list(raw_list, raw_names if isinstance(raw_names, str) else "")
        wide = any(e.columns >= MAX_STATIC_COLUMNS for e in entries)
        if for_write:
            problems = write_problems(facts, raw_list, entries)
            if problems:
                raise RouterError(
                    what="not rewriting the ASUS router's DHCP reservations",
                    why="; ".join(problems),
                    how="change them in the router's web UI; report the firmware "
                    "(`router detect --json`)",
                )
            # The page's own row-reading script says whether rows carry a name column; a
            # row with a DNS column alone is not evidence of one.
            wide = wide or "dhcp_staticlist_col[3]" in page
        return StaticState(
            entries, enabled_flag(facts["dhcp_static_x"]), wide, facts, raw=raw_list, page=page
        )

    def _dhcp_page(self) -> str:
        """The Advanced_DHCP page: the live form a write starts from."""
        for attempt in (0, 1):
            text = self.transport.send(
                HttpRequest("GET", f"/{DHCP_PAGE}", headers=self._headers(DHCP_PAGE))
            )
            if not is_login_answer(text):
                return text
            if attempt == 0 and not self._relogin_used:
                self._jar().clear()
                self._ensure_session()  # the run's one replacement login
                continue
            break
        raise NotLoggedInError(
            what="the ASUS router ended the admin session",
            why=f"{DHCP_PAGE} answered its login page",
            how="try again; if it repeats another client may be signing in as admin",
        )

    def reservations(self) -> list[Reservation]:
        return [
            Reservation(mac=e.mac, ip=e.ip, name=e.hostname or None)
            for e in self._static_state().entries
        ]

    def leases(self) -> list[Lease]:
        """Static entries, plus the online clients the router says got their address by DHCP
        (it keeps no lease file this driver can read: no expiry is reported)."""
        state = self._static_state()
        if state.enabled is None:
            raise RouterError(
                what="the ASUS router's reservations cannot be called active or inactive",
                why=f"dhcp_static_x is {state.facts['dhcp_static_x']!r}, not 0 or 1",
                how="the saved rows are in the router's web UI (Advanced > LAN > DHCP Server); "
                "report the firmware (`router detect --json`)",
            )
        reserved = {e.mac: e for e in state.entries}
        # with manual assignment off the saved rows are not in force: listed, but inactive
        leases = [
            Lease(
                mac=e.mac,
                ip=e.ip,
                hostname=e.hostname or None,
                kind="reservation",
                active=state.enabled,
            )
            for e in reserved.values()
        ]
        for row in self._client_rows():
            mac = mac_or_none(clean_text(row.get("mac")))
            ip = ipv4_or_none(clean_text(row.get("ip")))
            if (
                mac is None
                or (state.enabled and mac in reserved and reserved[mac].ip == ip)
                or not ip
                or str(row.get("isOnline")) != "1"
                or clean_text(row.get("ipMethod")).upper() != "DHCP"
            ):
                continue
            name = clean_text(row.get("nickName")) or clean_text(row.get("name")) or None
            leases.append(Lease(mac=mac, ip=ip, hostname=name))
        return leases

    # ── writes: static DHCP ──────────────────────────────────────────────────
    def _apply_plan(
        self,
        summary: str,
        state: StaticState,
        entries: list[StaticEntry],
        enable: bool,
        touched: str,
        extra_notes: tuple[str, ...] = (),
    ) -> WritePlan:
        """The Advanced_DHCP page's own form, as the live page renders it, with the list, the
        enable radio and the service to restart set the way the page's script sets them."""
        try:
            form = htmlform.parse(state.page).form(APPLY_PATH.lstrip("/"))
            for name in ("dhcp_staticlist", "dhcp_static_x", "action_script", "action_wait"):
                form.control(name)
        except UsageError as exc:
            raise RouterError(
                what="the ASUS router's DHCP page has no form this driver can fill",
                why=exc.what,
                how="change reservations in the router's web UI; report the firmware "
                "(`router detect --json`)",
            ) from exc
        if form.has("dhcp_hostnames"):
            # older firmware keeps names in a second variable this driver does not rebuild
            raise RouterError(
                what="not rewriting the ASUS router's DHCP reservations",
                why="its apply form carries dhcp_hostnames, which a rewrite would blank or corrupt",
                how="change reservations in the router's web UI",
            )
        fill_form(form, render_static_list(entries), enable)
        fields = tuple(form.successful())
        uncarried = uncarried_fields(fields, render_static_list(entries), enable)
        if uncarried:
            raise RouterError(
                what="the ASUS router's DHCP form cannot carry the requested setting",
                why=f"{', '.join(uncarried)} would not be submitted exactly once with the "
                "planned value",
                how="change reservations in the router's web UI",
            )
        secrets = frozenset(
            c.name for c in form.controls if c.type == "password" or c.name == TOKEN_COOKIE
        )
        request = HttpRequest(
            "POST",
            APPLY_PATH,
            kind="write",
            fields=fields,
            secret_fields=secrets,
            headers=self._headers(DHCP_PAGE),
            note="the Advanced_DHCP page's own form: manual assignment list, dnsmasq restart",
        )
        notes = ["dnsmasq restarts: DHCP and DNS answers pause for a few seconds", *extra_notes]
        if enable and not state.enabled:
            notes.append("manual DHCP assignment is off on the router; this turns it on")
        if not enable:
            notes.append("manual DHCP assignment stays as it is on the router")
        return WritePlan(
            summary=summary,
            steps=[
                self._unchanged(state, fields, enable),
                request,
                self._accepted(entries, enable, touched),
            ],
            notes=notes,
            verified=False,
        )

    def _unchanged(
        self, state: StaticState, planned: tuple[tuple[str, str], ...], enable: bool
    ) -> Deferred:
        """Just before the apply: the list is still the one the plan was built from. The apply
        replaces the whole list, so a row added since (in the web UI, over SSH) would be lost."""

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            now = self._static_state(for_write=True)
            fresh = htmlform.parse(now.page).form(APPLY_PATH.lstrip("/"))
            fill_form(fresh, dict(planned)["dhcp_staticlist"], enable)
            # the form as it renders now must submit exactly what the plan submits, field for
            # field (a control that became disabled or a setting that moved is a changed plan)
            same = tuple(fresh.successful()) == planned
            lan = {k: now.facts[k] for k in FORM_FACTS} == {k: state.facts[k] for k in FORM_FACTS}
            if now.raw != state.raw or now.enabled != state.enabled or not same or not lan:
                raise RouterError(
                    what="the ASUS router's DHCP settings changed since this plan was made",
                    why="applying it now would overwrite the newer list or settings",
                    how="run the command again",
                )
            return []

        return Deferred("check the reservation list is unchanged", check)

    def _accepted(self, expected: list[StaticEntry], enable: bool, touched: str) -> Deferred:
        """After the apply form: an answer that is the login page or an error, or a list that
        does not read back as planned, means the router did not take it."""

        def view(rows: list[StaticEntry]) -> list[tuple[str, str, str, str]]:
            # a row narrower than four columns has no name in the list: older firmware keeps
            # it in dhcp_hostnames, which the read-back merges in. The name of the row this
            # plan changed is not promised (the firmware may keep the old one); the name of
            # every other row must survive the apply.
            return sorted(
                (
                    e.mac,
                    e.ip,
                    e.dns,
                    e.hostname if e.columns >= MAX_STATIC_COLUMNS or e.mac != touched else "",
                )
                for e in rows
            )

        wanted = view(expected)

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            status, data = answer_status(previous)
            if status in SESSION_LOST or (data is None and is_login_answer(previous)):
                raise RouterError(
                    what="the ASUS router did not apply the DHCP change",
                    why="it answered with its login page: the session ended before the apply",
                    how="run the command again",
                )
            if status not in (None, 0):
                raise RouterError(
                    what="the ASUS router did not apply the DHCP change",
                    why=f"it answered error_status {status}",
                    how="run the command again; report the firmware if it repeats",
                )
            try:
                now = self._static_state()
            except RouterCliError as exc:
                raise RouterError(
                    what="the ASUS router's DHCP change was sent but could not be read back",
                    why=exc.what,
                    how="check the router's DHCP Server page before running the command again",
                ) from exc
            unreadable = list_problems(now.raw, now.entries)
            if unreadable:
                raise RouterError(
                    what="the ASUS router did not apply the DHCP change",
                    why=f"reading the list back shows rows that cannot be trusted: "
                    f"{'; '.join(unreadable)}",
                    how="check the router's DHCP Server page; run the command again if unchanged",
                )
            if view(now.entries) != wanted or now.enabled != enable:
                raise RouterError(
                    what="the ASUS router did not apply the DHCP change",
                    why="reading the list back does not show the planned reservations",
                    how="check the router's DHCP Server page; run the command again if unchanged",
                )
            return []

        return Deferred("check that the router accepted the form", check)

    def plan_reserve(self, mac: str, ip: str, name: str | None) -> WritePlan:
        mac = normalize_mac(mac)
        ip = validate_ipv4(ip)
        check_reservation_request(mac, name)
        state = self._static_state(for_write=True)
        check_reservation_address(state, mac, ip)
        entries = [e for e in state.entries if e.mac != mac]
        old = next((e for e in state.entries if e.mac == mac), None)
        row, extra = reserved_row(state, mac, ip, name, old)
        entries.append(row)
        verb = "update" if old else "add"
        return self._apply_plan(
            f"{verb} static DHCP lease {mac} -> {ip}", state, entries, True, mac, extra
        )

    def plan_unreserve(self, mac: str) -> WritePlan:
        mac = normalize_mac(mac)
        state = self._static_state(for_write=True)
        if not any(e.mac == mac for e in state.entries):
            raise UsageError(
                what=f"{mac} has no static DHCP lease on this router",
                why="nothing to remove",
                how="`router leases --reserved` lists them",
            )
        entries = [e for e in state.entries if e.mac != mac]
        return self._apply_plan(
            f"remove static DHCP lease {mac}", state, entries, state.enabled is True, mac
        )
