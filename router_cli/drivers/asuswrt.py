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
    page first and never guessed. A login is sent ONCE and never retried; ``preflight`` (what
    ``router login`` runs before the password prompt) refuses a login that is locked, shows a
    CAPTCHA (``error_num >= 2``), is blocked by another signed-in admin (9) or warns that one
    more failure locks it.

SESSION HYGIENE
    The firmware allows one admin session per login; ``end_session`` signs out the session this
    driver opened (``GET /Logout.asp``, a ``kind="logout"`` request) and never another's.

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
import html
import ipaddress
import json
import re
import secrets
import string
from dataclasses import dataclass
from http.cookiejar import Cookie, CookieJar
from typing import Any, ClassVar
from urllib.parse import urlsplit

from .. import htmlform
from .._errors import NotLoggedInError, RouterCliError, RouterError, UsageError, internal
from ..http import HttpRequest, HttpTransport, Transport
from ..models import (
    Device,
    Lease,
    Reservation,
    RouterInfo,
    Status,
    WanInfo,
    format_uptime,
    is_ipv4,
    is_mac,
    normalize_mac,
    validate_ipv4,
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

# error_status values the firmware answers with (from the login page's own script).
BAD_CREDENTIALS = 3
TRY_AGAIN = 7
LOGGED_OUT = 8
OTHER_ADMIN = 9
CAPTCHA = 10
LOCKED_OUT = 11
_NO_TOKEN, _BAD_TOKEN = 1, 2
_SESSION_LOST = frozenset({_NO_TOKEN, _BAD_TOKEN, LOGGED_OUT})
_REFERER_REFUSED = frozenset({4, 5, 6})

_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,256}")
_STATUS_RE = re.compile(r"""error_status["']?\s*[:=]\s*["']?(\d+)""")
_UPTIME_RE = re.compile(r"\((\d+)\s*secs?\s*since boot\)")
_LOGIN_INFO_RE = re.compile(r"login_info\s*=\s*tryParseJSON\(\s*'(.*?)'\s*\)", re.DOTALL)
_MODEL_BLOCK_RE = re.compile(r'class="prod_madelName"[^>]*>\s*([^<]*?)\s*<')
_MODEL_VAR_RE = re.compile(r"""'([A-Za-z0-9][\w\-]{2,})'\s*==\s*'PRT-AX57_GO'""")
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")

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
# What the Advanced_DHCP form carries besides the list; a write without them is not that form.
MAX_STATIC_COLUMNS = 4  # MAC, IP, DNS, host name
_FORM_FACTS = ("lan_ipaddr", "lan_netmask")
_STATIC_KEYS = (
    "dhcp_staticlist",
    "dhcp_static_x",
    "dhcp_hostnames",
    "lan_ipaddr",
    "lan_netmask",
)


# ── the login page ───────────────────────────────────────────────────────────
@dataclass(frozen=True)
class LoginPage:
    """What the unauthenticated login page says: its flow, model and login counters."""

    flow: str  # "v2" | "legacy"
    model: str
    error_status: int | None
    lock_time_s: int
    error_num: int
    lock_warning: bool
    state_known: bool  # the page's login_error_info() could be read


_PORT_RE = re.compile(r":\d+$")
_IPV4_TAIL_RE = re.compile(r"\.\d+$")


def _cookie_host(base_url: str) -> str:
    """The host ``http.cookiejar`` matches a cookie against (its ``eff_request_host``): the
    netloc without port, lower case, and ``.local`` appended to a name with no dot — which
    includes a bracketed IPv6 address (``[fd00::1].local``)."""
    host = _PORT_RE.sub("", urlsplit(base_url).netloc.rpartition("@")[2]).lower()
    return host if "." in host or _IPV4_TAIL_RE.search(host) else f"{host}.local"


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _login_flow(text: str) -> str | None:
    """ "v2" / "legacy": the action of the form that owns the login fields, not any mention of
    an endpoint in a script, a comment or another attribute. None when it is not one flow."""
    actions = {
        f.action.rsplit("/", 1)[-1]
        for f in htmlform.parse(text).forms
        if f.has("login_authorization") and f.has("login_passwd")
    }
    if actions >= {"login_v2.cgi", "login.cgi"}:
        return None  # two login forms: which one is live is a guess, and a guess costs an attempt
    if "login_v2.cgi" in actions:
        return "v2"
    return "legacy" if "login.cgi" in actions else None


def _page_model(text: str) -> str:
    block = _MODEL_BLOCK_RE.search(text)
    if block and not block.group(1).startswith("<#"):
        return html.unescape(block.group(1))
    var = _MODEL_VAR_RE.search(text)
    return var.group(1) if var else ""


def _page_login_state(text: str) -> tuple[dict[str, Any], bool]:
    """The page's ``login_error_info()`` object and whether its counters are readable (absent
    counters mean "no failures"; one that is there must be a number)."""
    raw = _LOGIN_INFO_RE.search(text)
    if not raw:
        return {}, False
    try:
        parsed = json.loads(raw.group(1))
    except ValueError:
        return {}, False
    if not isinstance(parsed, dict):
        return {}, False
    counter_ok = "error_num" not in parsed or _int(parsed["error_num"]) is not None
    status_ok = str(parsed.get("error_status", "")).strip() in ("", *map(str, range(0, 12)))
    return parsed, counter_ok and status_ok


def parse_login_page(text: str) -> LoginPage | None:
    """The login page of an ASUSWRT router, or None when ``text`` is not one."""
    if "login_authorization" not in text or "login_passwd" not in text:
        return None
    flow = _login_flow(text)
    if flow is None:
        return None
    info, known = _page_login_state(text)
    return LoginPage(
        flow=flow,
        model=_page_model(text),
        error_status=_int(info.get("error_status")),
        lock_time_s=_int(info.get("lock_time")) or 0,
        error_num=_int(info.get("error_num")) or 0,
        lock_warning=bool(_int(info.get("last_time_lock_warning"))),
        state_known=known,
    )


_LOGIN_REDIRECT_RE = re.compile(r"location[^;]{0,60}Main_Login\.asp", re.IGNORECASE)


def _is_login_answer(text: str) -> bool:
    """The login page itself, or the script/redirect that sends a client there: what the
    router answers a request whose session it no longer knows."""
    return parse_login_page(text) is not None or bool(_LOGIN_REDIRECT_RE.search(text))


def _json_object(text: str) -> dict[str, Any] | None:
    body = text.lstrip("\ufeff \t\r\n")
    if not body.startswith("{"):
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _answer_status(text: str) -> tuple[int | None, dict[str, Any] | None]:
    """(``error_status`` or None, the JSON object or None for a non-JSON answer) of one answer."""
    data = _json_object(text)
    if data is not None:
        return (_int(data["error_status"]) if "error_status" in data else None), data
    found = _STATUS_RE.search(text)
    return (int(found.group(1)) if found else None), None


# The firmware prints special bytes as ``&#<decimal byte>`` with NO semicolon and no padding:
# 32..99 take two digits, 100..255 three, so ``&#392G`` is ``'`` then ``2G``. A generic HTML
# unescape would read ``&#6002`` (``<`` then ``02:``) or ``&#392`` as one number, and it would
# decode a literal ``&amp`` (sent as ``&#38amp``) a second time: no named entities are decoded.
_ESCAPE_RUN_RE = re.compile(r"(?:&#(?:1\d\d|2[0-4]\d|25[0-5]|[3-9]\d))+")
_ESCAPE_CODE_RE = re.compile(r"&#(\d+)")


def _decode(value: str) -> str:
    """An nvram string as the firmware prints it. A run of byte escapes is decoded as UTF-8
    (``Caf&#195&#169`` is ``Café``)."""

    def run(match: re.Match[str]) -> str:
        codes = bytes(int(c) for c in _ESCAPE_CODE_RE.findall(match.group(0)))
        return codes.decode("utf-8", errors="replace")

    return _ESCAPE_RUN_RE.sub(run, value)


def _text(value: Any) -> str:
    return _decode(value).strip() if isinstance(value, str) else ""


def _ipv4_or_none(value: str) -> str | None:
    """A client address the router reports, kept only when it is an IPv4 literal: the
    inventory and the scanner would resolve any other string as a host name."""
    return value if is_ipv4(value) else None


def _mac_or_none(value: str) -> str | None:
    if not value or not is_mac(value):
        return None
    mac = normalize_mac(value)
    return None if mac == "00:00:00:00:00:00" else mac


def _firmware(facts: dict[str, str]) -> str:
    """The version the UI shows: ``<firmver>.<buildno>_<extendno>``."""
    version = ".".join(p for p in (facts.get("firmver"), facts.get("buildno")) if p)
    ext = facts.get("extendno", "")
    return f"{version}_{ext}" if version and ext else version


def _uptime_of(facts: dict[str, Any]) -> int | None:
    found = _UPTIME_RE.search(str(facts.get("uptime", "")))
    seconds = int(found.group(1)) if found else 0
    # zero or more than a decade is a router that does not know, not a reading
    return seconds if 0 < seconds < 10 * 365 * 86400 else None


def _connected_seconds(text: str) -> int | None:
    """``wlConnectTime`` as ``HH:MM:SS`` (or ``D:HH:MM:SS``) in seconds."""
    parts = [_int(p) for p in text.split(":")] if text else []
    if not parts or len(parts) > 4:
        return None
    seconds = 0
    for part, weight in zip(parts, [86400, 3600, 60, 1][-len(parts) :], strict=True):
        if part is None:
            return None
        seconds += part * weight
    return seconds


@dataclass
class _StaticEntry:
    mac: str
    ip: str
    dns: str = ""
    hostname: str = ""
    columns: int = 2


@dataclass
class _StaticState:
    entries: list[_StaticEntry]
    enabled: bool
    wide: bool  # entries carry dns + hostname columns (current firmware)
    facts: dict[str, str]
    raw: str  # dhcp_staticlist as read
    page: str  # the Advanced_DHCP page the write form comes from ("" for a read)


def parse_static_list(raw: str, hostnames: str = "") -> list[_StaticEntry]:
    """``dhcp_staticlist``: ``<MAC>IP`` entries, current firmware ``<MAC>IP>DNS>HOSTNAME``;
    older firmware keeps the names apart in ``dhcp_hostnames`` (``<MAC>name``)."""
    names: dict[str, str] = {}
    for item in _decode(hostnames).split("<"):
        mac, _, name = item.partition(">")
        if _mac_or_none(mac):
            names[normalize_mac(mac)] = name
    entries: list[_StaticEntry] = []
    for item in _decode(raw).split("<"):
        cols = item.split(">")
        if len(cols) < 2:
            continue
        found = _mac_or_none(cols[0])
        if found is None or not is_ipv4(cols[1]):
            continue
        entries.append(
            _StaticEntry(
                mac=found,
                ip=cols[1].strip(),
                dns=cols[2].strip() if len(cols) > 2 else "",
                hostname=cols[3].strip() if len(cols) > 3 else names.get(found, ""),
                columns=len(cols),
            )
        )
    return entries


def _write_problems(facts: dict[str, str], raw_list: str, entries: list[_StaticEntry]) -> list[str]:
    """What makes the live list unsafe to rewrite (empty: it is complete and lossless)."""
    rows = [r for r in _decode(raw_list).split("<") if r.strip()]
    problems = []
    if len(rows) != len(entries):
        problems.append(f"{len(rows) - len(entries)} of {len(rows)} list rows are unreadable")
    if any(e.columns > MAX_STATIC_COLUMNS for e in entries):
        problems.append(f"rows have more than {MAX_STATIC_COLUMNS} columns")
    if facts["dhcp_static_x"] not in ("0", "1"):
        problems.append(f"dhcp_static_x is {facts['dhcp_static_x']!r}, not 0 or 1")
    return problems + [f"no {k}" for k in _FORM_FACTS if not facts[k]]


def _check_reservation_request(mac: str, name: str | None) -> None:
    if mac == "00:00:00:00:00:00":
        raise UsageError(
            what="00:00:00:00:00:00 cannot be reserved",
            why="the router does not keep an all-zero MAC in its list",
            how="give the client's real MAC",
        )
    if name is not None and not _HOSTNAME_RE.fullmatch(name):
        raise UsageError(
            what=f"{name!r} is not a usable reservation name",
            why="the router keeps it as a host name: letters, digits, - and _, up to 32",
            how="pick a shorter plain name",
        )


def _check_reservation_address(state: _StaticState, mac: str, ip: str) -> None:
    """The address must be a host address of the router's LAN, not the router's own, and not
    reserved for another MAC: what the web UI's own form check enforces."""
    lan, mask = state.facts["lan_ipaddr"], state.facts["lan_netmask"]
    try:
        net = ipaddress.ip_network(f"{lan}/{mask}", strict=False)
    except ValueError as exc:
        raise RouterError(
            what="the ASUS router's LAN address is unreadable",
            why=f"lan_ipaddr={lan!r} lan_netmask={mask!r}",
            how="report the firmware (`router detect --json`)",
        ) from exc
    address = ipaddress.IPv4Address(ip)
    if address not in net or address in (net.network_address, net.broadcast_address):
        raise UsageError(
            what=f"{ip} is not a host address of the router's LAN {net}",
            why="a reservation must sit in the LAN the router serves",
            how=f"choose an address inside {net}",
        )
    if ip == lan:
        raise UsageError(
            what=f"{ip} is the router's own address",
            why="it cannot be reserved for a client",
            how="choose another address",
        )
    clash = next((e for e in state.entries if e.ip == ip and e.mac != mac), None)
    if clash:
        raise UsageError(
            what=f"{ip} is already reserved for {clash.mac}",
            why="the router rejects two reservations for one address",
            how="free it first (`router unreserve`) or choose another address",
        )


def _reserved_row(
    state: _StaticState, mac: str, ip: str, name: str | None, old: _StaticEntry | None
) -> tuple[_StaticEntry, tuple[str, ...]]:
    """The row for the reservation and the notes about what the router will not keep."""
    hostname = name if name is not None else (old.hostname if old else "")
    extra: tuple[str, ...] = ()
    if not state.wide:
        if name:
            extra = ("this firmware's static list has no name column: the name is not stored",)
        hostname = ""
    columns = 4 if state.wide else 2
    if old is not None and not (name and state.wide):
        columns = old.columns  # an update keeps the row's own layout unless a name is added
    row = _StaticEntry(
        mac=mac, ip=ip, dns=old.dns if old else "", hostname=hostname, columns=columns
    )
    return row, extra


_SET_BY_PLAN = frozenset({"dhcp_staticlist", "dhcp_static_x", "action_script", "action_wait"})


def _fill_form(form: htmlform.Form, static_list: str, enable: bool) -> None:
    """What the Advanced_DHCP page's own script sets before it submits."""
    form.set("dhcp_staticlist", static_list)
    form.check("dhcp_static_x", True, value="1" if enable else "0")
    form.set("action_script", "restart_dnsmasq")
    form.set("action_wait", "5")


def render_static_list(entries: list[_StaticEntry]) -> str:
    """Each row in the shape it was read in (an untouched row never changes layout)."""
    out = []
    for e in entries:
        head = f"<{e.mac.upper()}>{e.ip}"
        if e.columns <= 2:
            out.append(head)
        elif e.columns == 3:
            out.append(f"{head}>{e.dns}")
        else:
            out.append(f"{head}>{e.dns}>{e.hostname}")
    return "".join(out)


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
        "page and sent once, never retried: the firmware demands a CAPTCHA after 2 bad logins "
        "and locks after 5 and 10",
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
        return page

    def _check_login_page(self, page: LoginPage) -> None:
        """Refuse a login that cannot work or that the firmware would count against a lock."""
        if not page.state_known:
            raise NotLoggedInError(
                what="not logging in to the ASUS router: its login state is unreadable",
                why="the page's login_error_info() is missing or not JSON, so a lock or a "
                "CAPTCHA could not be ruled out",
                how="log in once in a browser; report the firmware (`router detect --json`)",
            )
        if page.error_status == LOCKED_OUT:
            raise NotLoggedInError(
                what="the ASUS router has locked its login for good",
                why="10 bad logins; ASUSWRT then waits for a factory reset",
                how="reset the router with its hardware button; router-cli cannot unlock it",
            )
        if page.error_status == TRY_AGAIN:
            raise NotLoggedInError(
                what="the ASUS router has locked its login for now",
                why=f"too many bad logins; {page.lock_time_s} s of the lock are left",
                how="wait for the lock to end, then `router login`; do not retry meanwhile",
            )
        if page.error_status == CAPTCHA:
            raise NotLoggedInError(
                what="the ASUS router asks for a CAPTCHA",
                why="its login page reports error 10; router-cli cannot solve a CAPTCHA",
                how="log in once in a browser and solve it, then `router login`",
            )
        if page.error_status == OTHER_ADMIN:
            raise NotLoggedInError(
                what="the ASUS router refuses a new login",
                why="another client is signed in to its admin pages",
                how="sign out there (or wait for its session to expire), then `router login`",
            )
        if page.error_num >= MAX_ATTEMPTS_BEFORE_CAPTCHA or page.lock_warning:
            raise NotLoggedInError(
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
            "login after repeated bad attempts, router-cli sends your password once and never "
            "retries"
        )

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
        except RouterError as exc:
            raise NotLoggedInError(
                what="the ASUS router refused the login request",
                why=exc.what,
                how="check the host and driver (`router detect`)",
            ) from exc
        self._finish_login(text, page)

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
        nonce = (_json_object(nonce_text) or {}).get("nonce")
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
        status, answer = _answer_status(text)
        data = answer or {}
        if status not in (None, 0):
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
            raise self._rejected(before)
        self._opened_session = True
        # A token the client will not send back (a cookie scoped away from /appGet.cgi) would
        # be stored as a working login: one harmless read proves the session before it is kept.
        status, answer, _ = self._post_hook("uptime()")
        if status not in (None, 0) or not answer or "uptime" not in answer:
            if status not in _SESSION_LOST:
                self.end_session()  # the router did open a session: sign out of it
            self._opened_session = False
            self._jar().clear()
            raise NotLoggedInError(
                what="the ASUS router gave a token it does not accept",
                why="the first read after the login was refused or not answered",
                how="report the model (`router detect --json`) if the password is right",
            )

    def _login_error(self, status: int | None, data: dict[str, Any]) -> RouterCliError:
        wait = _int(data.get("remaining_lock_time")) or _int(data.get("lock_time")) or 0
        if status == BAD_CREDENTIALS:
            return NotLoggedInError(
                what="the ASUS router rejected the login",
                why="wrong user name or password (error 3); the router counts this",
                how="check the user (usually admin) and password; router-cli does not retry",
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
        how = "check the user (usually admin) and password; router-cli does not retry"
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
        if self._cookie_token() is not None:
            return
        if self._login_rejected:
            raise NotLoggedInError(
                what="not logging in to the ASUS router again",
                why="a login already failed in this run, and each bad attempt moves the router "
                "toward a CAPTCHA and a lock",
                how=f"fix it with `router login --driver {self.name} --host {self.bare_host}`",
            )
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no active admin session on the ASUS router",
                why="its hooks need a login and no credentials are stored",
                how=f"run `router login --driver {self.name} --host {self.bare_host}`",
            )
        self.login(*creds)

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
        status, data = _answer_status(text)
        return status, data, text

    def _hook(self, hook: str) -> dict[str, Any]:
        """One authenticated ``appGet.cgi`` call. A session the router ended is replaced by
        one new login per run, and only when a login already worked in this run."""
        for attempt in (0, 1):
            had_session = self._cookie_token() is not None or (
                self._opened_session and not self._relogin_used
            )
            self._ensure_session()
            status, data, text = self._post_hook(hook)
            if status in _SESSION_LOST or (data is None and _is_login_answer(text)):
                self._jar().clear()
                if attempt == 0 and had_session:
                    self._relogin_used = True
                    continue
                raise NotLoggedInError(
                    what="the ASUS router ended the admin session",
                    why=f"{HOOK_PATH} answered error_status {status}"
                    if status is not None
                    else f"{HOOK_PATH} answered its login page",
                    how="try again; if it repeats another client may be signing in as admin",
                )
            return self._hook_answer(status, data, text)
        raise NotLoggedInError(  # pragma: no cover
            what="the ASUS router keeps ending the session", why="", how=""
        )

    def _hook_answer(
        self, status: int | None, data: dict[str, Any] | None, text: str
    ) -> dict[str, Any]:
        """The JSON of a hook answer that is not a lost session, or the diagnosed error."""
        if status in _REFERER_REFUSED:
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
        return {k: _text(data.get(k)) for k in keys}

    def _radios(self, facts: dict[str, str]) -> list[dict[str, Any]]:
        radios: list[dict[str, Any]] = []
        seen_5g = 0
        for unit in RADIO_UNITS:
            mac = _mac_or_none(facts.get(f"wl{unit}_hwaddr", ""))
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
                    "channel": _int(facts.get(f"wl{unit}_channel")),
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
            mac = _mac_or_none(value)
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
            firmware=_firmware(facts),
            hardware=board if retail and retail != board else "",
            serial=facts.get("serial_no", ""),
            macs=macs,
        )

    def info(self) -> RouterInfo:
        keys = _IDENTITY_KEYS + _RADIO_KEYS
        facts = self._strings(self._query(keys), keys)
        return self._info_from(facts, self._radios(facts))

    def uptime_s(self) -> int | None:
        return _uptime_of(self._hook("uptime()"))

    def status(self) -> Status:
        keys = _IDENTITY_KEYS + _RADIO_KEYS + _WAN_KEYS
        data = self._query(keys, "uptime()")
        facts = self._strings(data, keys)
        radios = self._radios(facts)
        uptime = _uptime_of(data)
        lease = _int(facts.get("wan0_lease"))
        wan = WanInfo(
            ipv4=facts.get("wan0_ipaddr") or None,
            netmask=facts.get("wan0_netmask") or None,
            gateway=facts.get("wan0_gateway") or None,
            dns=facts.get("wan0_dns", "").split(),
            mac=_mac_or_none(facts.get("wan0_hwaddr", "")),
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
            mac = _mac_or_none(_text(row.get("mac")))
            if (
                mac is None
                or str(row.get("isAiBoard")) == "1"  # AiBoard: the router itself
                or str(row.get("isOnline")) != "1"
            ):
                continue
            iswl = str(row.get("isWL", "0"))
            wireless = iswl in _BAND_OF_ISWL
            rssi = _int(row.get("rssi")) if wireless else None
            devices.append(
                Device(
                    mac=mac,
                    ip=_ipv4_or_none(_text(row.get("ip"))),
                    hostname=_text(row.get("nickName")) or _text(row.get("name")) or None,
                    interface="wifi" if wireless else "lan",
                    band=_BAND_OF_ISWL.get(iswl),
                    rssi_dbm=rssi if rssi else None,
                    online=True,
                    connected_s=_connected_seconds(_text(row.get("wlConnectTime"))),
                    static_ip=_text(row.get("ipMethod")).lower() == "static",
                )
            )
        return devices

    def _static_state(self, for_write: bool = False) -> _StaticState:
        """The static DHCP list. For a write the live value must be complete and lossless: a
        missing ``dhcp_staticlist``, a row that does not parse, a row with columns this driver
        would drop, or an unknown enable flag would make the plan erase or change what the
        user did not ask to change."""
        data = self._query(_STATIC_KEYS)
        absent = [
            k for k in ("dhcp_staticlist", "dhcp_static_x") if not isinstance(data.get(k), str)
        ]
        if absent:
            raise RouterError(
                what="the ASUS router's answer has no DHCP reservation list",
                why=f"{', '.join(absent)} missing from the appGet.cgi answer",
                how="try again; report the firmware (`router detect --json`) if it repeats",
            )
        facts = self._strings(data, _STATIC_KEYS)
        raw_list = str(data["dhcp_staticlist"])
        raw_names = data.get("dhcp_hostnames")
        entries = parse_static_list(raw_list, raw_names if isinstance(raw_names, str) else "")
        wide = any(e.columns >= MAX_STATIC_COLUMNS for e in entries)
        page = ""
        if for_write:
            problems = _write_problems(facts, raw_list, entries)
            if problems:
                raise RouterError(
                    what="not rewriting the ASUS router's DHCP reservations",
                    why="; ".join(problems),
                    how="change them in the router's web UI; report the firmware "
                    "(`router detect --json`)",
                )
            page = self._dhcp_page()
            # The page's own row-reading script says whether rows carry a name column; a
            # row with a DNS column alone is not evidence of one.
            wide = wide or "dhcp_staticlist_col[3]" in page
        return _StaticState(
            entries, facts["dhcp_static_x"] == "1", wide, facts, raw=raw_list, page=page
        )

    def _dhcp_page(self) -> str:
        """The Advanced_DHCP page: the live form a write starts from."""
        text = self.transport.send(
            HttpRequest("GET", f"/{DHCP_PAGE}", headers=self._headers(DHCP_PAGE))
        )
        if _is_login_answer(text):
            raise NotLoggedInError(
                what="the ASUS router ended the admin session",
                why=f"{DHCP_PAGE} answered its login page",
                how="try again",
            )
        return text

    def reservations(self) -> list[Reservation]:
        return [
            Reservation(mac=e.mac, ip=e.ip, name=e.hostname or None)
            for e in self._static_state().entries
        ]

    def leases(self) -> list[Lease]:
        """Static entries, plus the online clients the router says got their address by DHCP
        (it keeps no lease file this driver can read: no expiry is reported)."""
        state = self._static_state()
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
            mac = _mac_or_none(_text(row.get("mac")))
            ip = _ipv4_or_none(_text(row.get("ip")))
            if (
                mac is None
                or (state.enabled and mac in reserved and reserved[mac].ip == ip)
                or not ip
                or str(row.get("isOnline")) != "1"
                or _text(row.get("ipMethod")).upper() != "DHCP"
            ):
                continue
            name = _text(row.get("nickName")) or _text(row.get("name")) or None
            leases.append(Lease(mac=mac, ip=ip, hostname=name))
        return leases

    # ── writes: static DHCP ──────────────────────────────────────────────────
    def _apply_plan(
        self,
        summary: str,
        state: _StaticState,
        entries: list[_StaticEntry],
        enable: bool,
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
        _fill_form(form, render_static_list(entries), enable)
        fields = tuple(form.successful())
        if [v for k, v in fields if k == "dhcp_static_x"] != ["1" if enable else "0"]:
            raise RouterError(
                what="the ASUS router's DHCP form cannot carry the requested setting",
                why="dhcp_static_x would not be submitted exactly once with the planned value",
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
                self._accepted(entries, enable),
            ],
            notes=notes,
            verified=False,
        )

    def _unchanged(
        self, state: _StaticState, planned: tuple[tuple[str, str], ...], enable: bool
    ) -> Deferred:
        """Just before the apply: the list is still the one the plan was built from. The apply
        replaces the whole list, so a row added since (in the web UI, over SSH) would be lost."""

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            now = self._static_state(for_write=True)
            fresh = htmlform.parse(now.page).form(APPLY_PATH.lstrip("/"))
            _fill_form(fresh, "", enable)
            # every field the plan resubmits that it did not set itself must still be as it was
            same = {(k, v) for k, v in planned if k not in _SET_BY_PLAN} == {
                (k, v) for k, v in fresh.successful() if k not in _SET_BY_PLAN
            }
            if now.raw != state.raw or now.enabled != state.enabled or not same:
                raise RouterError(
                    what="the ASUS router's DHCP settings changed since this plan was made",
                    why="applying it now would overwrite the newer list or settings",
                    how="run the command again",
                )
            return []

        return Deferred("check the reservation list is unchanged", check)

    def _accepted(self, expected: list[_StaticEntry], enable: bool) -> Deferred:
        """After the apply form: an answer that is the login page or an error, or a list that
        does not read back as planned, means the router did not take it."""

        def view(rows: list[_StaticEntry]) -> list[tuple[str, str, str, str]]:
            return sorted((e.mac, e.ip, e.dns, e.hostname) for e in rows)

        wanted = view(expected)

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            status, data = _answer_status(previous)
            if status in _SESSION_LOST or (data is None and _is_login_answer(previous)):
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
            now = self._static_state()
            if view(now.entries) != wanted or now.enabled != enable:
                raise RouterError(
                    what="the ASUS router did not apply the DHCP change",
                    why="reading the list back does not show the planned reservations",
                    how="check `router leases --reserved`; run the command again if unchanged",
                )
            return []

        return Deferred("check that the router accepted the form", check)

    def plan_reserve(self, mac: str, ip: str, name: str | None) -> WritePlan:
        mac = normalize_mac(mac)
        ip = validate_ipv4(ip)
        _check_reservation_request(mac, name)
        state = self._static_state(for_write=True)
        _check_reservation_address(state, mac, ip)
        entries = [e for e in state.entries if e.mac != mac]
        old = next((e for e in state.entries if e.mac == mac), None)
        row, extra = _reserved_row(state, mac, ip, name, old)
        entries.append(row)
        verb = "update" if old else "add"
        return self._apply_plan(
            f"{verb} static DHCP lease {mac} -> {ip}", state, entries, True, extra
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
        return self._apply_plan(f"remove static DHCP lease {mac}", state, entries, state.enabled)
