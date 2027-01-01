"""huawei_hg8xxx — Huawei GPON ONT gateways (EchoLife HG8145X6 / HG8145V5 / HG8245 / EG8145 ...)
through their built-in web UI. Read-only.

WHAT IS VERIFIED, AND WHAT IS NOT
    Verified by GET-only checks of the unauthenticated HG8145X6 login page:
    the ``ProductName`` variable (JavaScript-escaped, a hyphen arrives as
    ``\\x2d``),
    the ``/Cuscss/login.css`` skin, the token and login endpoints and the form fields its own
    script uses, the login-state variables (``LoginTimes``, ``errloginlockNum``,
    ``LockLeftTime``, ``FailStat``) and the flags that select a login flow
    (``isEncryptLoginData``, ``useChallengeCode``, ``checkDeviceSnFlag``, ``CfgMode``).
    Detection and the login request are built from that page.
    NOT verified against this firmware — no password was ever sent to the box: the answer to
    a login (the session cookie) and every page behind the login. Those follow what third-party
    tooling documents for the HG8145V5 / HG8145X7: a page's data is ``new Thing("a", "b")``
    calls, the fields named by ``function Thing(x, y)``. Rows are matched by class OR field
    name, a section that differs is reported under ``extra.unavailable``, and a page that is
    not what it should be raises a diagnosed ``RouterError`` — never a traceback.

THE LOGIN (what the page's own script does, in the order it does it)
    1. ``GET /``                       the login page; ``parse_login_page`` reads its state
    2. ``POST /asp/GetRandCount.asp``  a one-time token (the answer starts with a UTF-8 BOM)
    3. ``POST /login.cgi``             ``UserName``, ``PassWord`` = base64(password),
                                       ``Language``, ``x.X_HW_Token`` = the token, with the
                                       cookie ``Cookie=body:Language:english:id=-1`` that the
                                       script sets just before it submits
    A good login answers with ``Set-Cookie: Cookie=sid=...:Language:english:id=<n>``
    (``CookieHttps`` over TLS), a bad one without ``sid`` (documented for the HG8145V5). That
    cookie IS the session, so this driver keeps a ``CookieJar`` on the transport
    (``HttpTransport.cookies``). Flows this driver does not speak are refused up front, with
    the reason: the encrypted login (Diffie-Hellman + AES), a verification code, a device
    serial number on the form, the Vodacom PBKDF2 variant. A firmware that serves its login
    page only over TLS on another port (HG8145X7 style) is not recognised at all.

SESSION HYGIENE
    A login ENDS ANY OTHER SESSION of the same account: running this logs a browser out of
    the admin pages. ``end_session`` closes only the session this driver opened:
    ``POST /html/ssmp/common/GetRandToken.asp`` for a token, then ``POST /logout.cgi`` with it
    (a ``kind="logout"`` request — the only one the path guard lets name logout).

THE LOCKOUT
    The login locks after ``errloginlockNum`` (3) bad attempts. The driver therefore never
    retries, and refuses to spend the LAST spare attempt (``SPARE_ATTEMPTS``): with stale
    credentials on a timer it would otherwise lock the owner out of the box every few
    minutes. A successful login (in a browser, say) is assumed to clear the counter, as the
    login page's own messages imply; that is not verified on this firmware.
    ``preflight`` (what ``router login`` runs before it asks for the password) reads that
    state with one GET and applies the same refusals, so a password is never typed for a login
    that would not be sent.

WHAT IT CANNOT DO
    Writes: there are none (no ``WritePlan`` is ever returned). Some firmware binds the login
    token to the TCP connection that fetched it; ``HttpTransport`` opens a connection per
    request, so on such firmware the login fails (reported as a rejected login).
"""

from __future__ import annotations

import base64
import re
import struct
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from http.cookiejar import Cookie, CookieJar
from typing import Any, ClassVar
from urllib.parse import urlsplit

from .._errors import (
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UnsupportedError,
    UsageError,
    internal,
)
from ..http import HttpRequest, HttpTransport, Transport
from ..models import (
    Device,
    Lease,
    PortForward,
    Reservation,
    RouterInfo,
    Status,
    WanInfo,
    format_uptime,
    is_ipv4,
    is_mac,
    normalize_mac,
    uptime_seconds,
)
from . import huawei_write
from ._huawei_lock import login_guard
from .base import BaseDriver, Capability, SettingSpec, WritePlan

ROOT = "/"
TOKEN_PATH = "/asp/GetRandCount.asp"
LOGIN_PATH = "/login.cgi"
SESSION_TOKEN_PATH = "/html/ssmp/common/GetRandToken.asp"
LOGOUT_PATH = "/logout.cgi?RequestFile=html/logout.html"
DEVICE_INFO = "/html/ssmp/deviceinfo/deviceinfo.asp"
LAN_USERS = "/html/bbsp/common/GetLanUserDevInfo.asp"
DHCP_STATIC = "/html/bbsp/dhcpstatic/dhcpstatic.asp"
LAN_CONFIG = "/html/bbsp/dhcpservercfg/dhcp2.asp"
PORT_MAPPING = "/html/bbsp/portmapping/portmapping.asp"
PORT_MAPPING_ENHANCED = "/html/bbsp/portmapping/portmappingnew.asp"
DMZ_PAGE = "/html/bbsp/dmz/dmz.asp"
WLAN_INFO = "/html/amp/wlaninfo/wlaninfo.asp"
WLAN_CLIENTS = "/html/amp/wlaninfo/getassociateddeviceinfo.asp"  # POST, a read
OPTICS = "/html/amp/opticinfo/opticinfo.asp"
WAN_LIST = "/html/bbsp/common/getwanlist.asp"  # POST, a read
WAN_FIELDS = "/html/bbsp/common/getWanDynamicData.asp"  # names the fields of WAN_LIST's rows

# The name of the web UI's session cookie; over TLS the firmware calls it CookieHttps.
SESSION_COOKIE = "Cookie"
DEFAULT_LANGUAGE = "english"

# ProductName values of the Huawei ONT families: HG8xxx (HomeGateway), EG8xxx (EchoLife), HS/HN.
_FAMILY = re.compile(r"(?:HG|EG|HS|HN)\d{3,4}", re.IGNORECASE)
_JS_VAR = re.compile(r"""\bvar\s+(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")""")
_ENCRYPT_FLAG = re.compile(r"isEncryptLoginData\s*=\s*\(\s*'(\d)'\s*===\s*'1'\s*\)")
_LANGUAGE = re.compile(r"[a-z]{2,20}")
_JS_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\(.)", re.DOTALL)
_JS_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_SIGNATURE = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)")
_CALL = re.compile(
    r"""new\s+(\w+)\s*\(\s*((?:(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*(?:,\s*)?)+)\)"""
)
_NEW = re.compile(r"new\s+(\w+)\s*\(")
_STRING = re.compile(r""""((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'""")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
_AUTH_REFUSED = re.compile(r"answered HTTP (?:401|403)\b")
_TOKEN_OK = re.compile(r"[^\s<>]{1,256}")
_WAN_INSTANCE = (
    r"InternetGatewayDevice\.WANDevice\.[1-9]\d{0,8}\.WANConnectionDevice\.[1-9]\d{0,8}"
    r"\.WAN(?:IP|PPP)Connection\.[1-9]\d{0,8}"
)
_FORWARD_INSTANCE = rf"{_WAN_INSTANCE}\.PortMapping\.[1-9]\d{{0,8}}"
_PORT_INSTANCE = rf"({_FORWARD_INSTANCE})\.X_HW_Portlist\.[1-9]\d{{0,8}}"


def js_unescape(raw: str) -> str:
    """The value of a JavaScript string literal's body: ``\\x2d`` -> ``-``, ``\\u00e9`` -> é.

    Data pages carry non-ASCII text as UTF-8 BYTES written ``\\xNN``; those are decoded back
    to text when they form valid UTF-8, and left as Latin-1 characters otherwise.
    """

    def one(match: re.Match[str]) -> str:
        if match.group(1):
            return chr(int(match.group(1), 16))
        if match.group(2):
            return chr(int(match.group(2), 16))
        char = match.group(3)
        return _JS_SIMPLE.get(char, char)

    text = _JS_ESCAPE.sub(one, raw)
    try:
        return text.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


def js_base64(text: str) -> str:
    """base64 as the login page's own ``base64encode`` computes it: every UTF-16 code unit is
    cut to its low byte (``charCodeAt(i) & 0xff``). For ASCII that is plain base64; for the
    rest it is what a browser would have sent, which is what the gateway expects."""
    raw = text.encode("utf-16-le", "surrogatepass")
    units = struct.unpack(f"<{len(raw) // 2}H", raw)
    return base64.b64encode(bytes(unit & 0xFF for unit in units)).decode("ascii")


def _int(value: str | None, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except ValueError:
        return default


def _number(text: str | None) -> float | None:
    match = _NUMBER.search(text or "")
    return float(match.group()) if match else None


# ── the unauthenticated login page ───────────────────────────────────────────
@dataclass(frozen=True)
class LoginPage:
    """What the login page says about the box and the state of its login."""

    model: str  # ProductName, e.g. "HG8145X6" ("" when the firmware hides it)
    cfg_mode: str  # the ISP's customisation code of the firmware ("" when it says none)
    language: str
    bad_attempts: int  # LoginTimes: consecutive bad logins
    attempt_limit: int  # errloginlockNum
    mode_check_times: int
    lock_left_s: int  # LockLeftTime: seconds of lockout still to run
    fail_stat: str
    encrypted_login: bool
    challenge_code: bool
    needs_device_sn: bool

    @property
    def locked(self) -> bool:
        """The page's own rule: FailStat 1, or the limit reached while the countdown runs."""
        over = max(self.bad_attempts, self.mode_check_times) >= self.attempt_limit
        return self.fail_stat == "1" or (over and self.lock_left_s > 0)

    @property
    def attempts_left(self) -> int:
        return max(self.attempt_limit - self.bad_attempts, 0)

    @property
    def unsupported_flow(self) -> str | None:
        """Why router-cli cannot log in to this firmware variant (None: it speaks the flow)."""
        if self.encrypted_login:
            return "an encrypted login (Diffie-Hellman key exchange + AES)"
        if self.needs_device_sn:
            return "a device serial number on the login form"
        if self.challenge_code or self.cfg_mode in ("TOT", "THAILANDNT2"):
            return "a verification code on the login form"
        if self.cfg_mode == "DVODACOM2WIFI":
            return "the Vodacom PBKDF2/SHA-256 login"
        return None


def parse_login_page(text: str) -> LoginPage | None:
    """Read a Huawei ONT login page; None when ``text`` is not one.

    A page counts as Huawei's when it has the login form AND either a ProductName of the
    ONT families or the firmware's own assets (the ``/Cuscss/login.css`` skin with the
    ``X_HW_Token`` / ``login.cgi`` names). A bare ProductName is not enough.
    """
    variables: dict[str, str] = {}
    for match in _JS_VAR.finditer(text):
        value = match.group(2) if match.group(2) is not None else match.group(3)
        variables.setdefault(match.group(1), js_unescape(value))
    model = variables.get("ProductName", "").strip()
    has_form = "txt_Username" in text and "txt_Password" in text
    own_assets = "/Cuscss/login.css" in text and ("X_HW_Token" in text or "login.cgi" in text)
    if not has_form or not (_FAMILY.match(model) or own_assets):
        return None
    encrypt = _ENCRYPT_FLAG.search(text)
    language = variables.get("Var_LastLoginLang") or variables.get("Var_DefaultLang") or ""
    return LoginPage(
        model=model,
        cfg_mode=variables.get("CfgMode", "").upper(),
        language=language if _LANGUAGE.fullmatch(language) else DEFAULT_LANGUAGE,
        bad_attempts=_int(variables.get("LoginTimes")),
        attempt_limit=_int(variables.get("errloginlockNum"), 3) or 3,
        mode_check_times=_int(variables.get("ModeCheckTimes")),
        lock_left_s=_int(variables.get("LockLeftTime")),
        fail_stat=variables.get("FailStat", ""),
        encrypted_login=bool(encrypt and encrypt.group(1) == "1"),
        challenge_code=variables.get("useChallengeCode") == "1",
        needs_device_sn=variables.get("checkDeviceSnFlag") == "1",
    )


# ── data pages: ``new Thing("a", "b")`` named by ``function Thing(x, y)`` ────
def _differs(what: str, why: str) -> RouterError:
    """A page that is not the documented one: a diagnosed error, never a traceback."""
    return RouterError(
        what=what,
        why=why,
        how="this firmware differs from the documented HG8145 pages; report the model "
        "(`router detect --json`) and the page",
    )


@dataclass(frozen=True)
class DataPage:
    """The rows of one data page, by the class that built them."""

    rows: dict[str, list[dict[str, str]]]
    declared: dict[str, list[str]]  # every ``function Thing(x, y)``: class -> field names
    unparsed: dict[str, int]  # ``new Thing(...)`` calls that are not plain string rows

    def _classes_for(self, classes: tuple[str, ...], fields: tuple[str, ...]) -> list[str]:
        named = [c for c in classes if c in self.declared]
        if named:
            return named
        return [c for c, names in self.declared.items() if all(f in names for f in fields)]

    def find(
        self,
        label: str,
        classes: tuple[str, ...],
        fields: tuple[str, ...],
        *,
        complete: bool = False,
    ) -> list[dict[str, str]]:
        """Rows of the named classes (else of any class that has all of ``fields``).

        No rows is fine when the page declares the class (an empty table); a page that
        declares no such class is not the page this driver knows and raises, and so does a
        page whose rows are all in a form this parser does not read (an empty answer there
        would be a silent lie).
        """
        chosen = self._classes_for(classes, fields)
        if not chosen:
            raise _differs(
                f"the Huawei {label} page has an unexpected layout",
                f"it declares no {' / '.join(classes)}, nor any record with {', '.join(fields)}",
            )
        found = [row for name in chosen for row in self.rows.get(name, [])]
        if (complete or not found) and any(self.unparsed.get(name) for name in chosen):
            raise _differs(
                f"the Huawei {label} page has rows router-cli cannot read",
                "its records are built from arguments that are not plain strings",
            )
        return found


def _parse_rows(
    page: str, declared: dict[str, list[str]]
) -> tuple[dict[str, list[dict[str, str]]], dict[str, int]]:
    """The rows of ``page`` (first sight of each ``domain`` wins) and how many calls of each
    declared class were plain string rows, duplicates included."""
    rows: dict[str, list[dict[str, str]]] = {}
    seen: set[tuple[Any, ...]] = set()
    parsed: dict[str, int] = {}
    for name, args in _CALL.findall(page):
        names = declared.get(name)
        if names is None:
            continue
        parsed[name] = parsed.get(name, 0) + 1
        values = [js_unescape(a or b).strip() for a, b in _STRING.findall(args)]
        row = dict(zip(names, values, strict=False))
        key = (name, row.get("domain") or tuple(row.items()))
        if key not in seen:
            seen.add(key)
            rows.setdefault(name, []).append(row)
    return rows, parsed


def parse_data_page(page: str, signatures: str = "") -> DataPage:
    """Every ``new Thing("a", "b")`` of ``page`` as a dict named by ``function Thing(x, y)``
    (which may sit in ``signatures`` instead). Pages repeat their rows with timers that have
    moved on in between, so a row with a ``domain`` (its place in the settings tree) comes back
    once, as first seen; a call with a non-literal argument is code, not data, and is skipped.
    """
    declared = {
        name: [arg.strip() for arg in args.split(",") if arg.strip()]
        for name, args in _SIGNATURE.findall(signatures + "\n" + page)
    }
    rows, parsed = _parse_rows(page, declared)
    calls = Counter(name for name in _NEW.findall(page) if name in declared)
    unparsed = {name: count - parsed.get(name, 0) for name, count in calls.items()}
    return DataPage(rows=rows, declared=declared, unparsed=unparsed)


def _setting_layout(what: str) -> RouterError:
    return _differs(
        f"cannot read Huawei {what}", "the page did not contain complete, supported records"
    )


def _rule_array(
    text: str, name: str, constructor: str, fields: tuple[str, ...]
) -> list[dict[str, str]]:
    """Read a server-populated array up to its `null` terminator, not the page's UI code."""
    start = re.search(rf"\bvar\s+{name}\s*=\s*new\s+Array\s*\(\s*", text)
    if not start:
        raise _setting_layout(name)
    end = re.compile(r"null\s*\)\s*;")
    comma = re.compile(r"\s*,\s*")
    rows: list[dict[str, str]] = []
    pos = start.end()
    while not end.match(text, pos):
        match = _CALL.match(text, pos)
        separator = comma.match(text, match.end()) if match else None
        if not match or not separator or match[1] != constructor:
            raise _setting_layout(name)
        values = tuple(js_unescape(a or b).strip() for a, b in _STRING.findall(match[2]))
        if len(values) != len(fields):
            raise _setting_layout(name)
        rows.append(dict(zip(fields, values, strict=True)))
        pos = separator.end()
    return rows


def _flag(text: str, name: str, value: str) -> bool:
    return bool(re.search(rf"""\bvar\s+{name}\s*=\s*(['"]){value}\1\s*;""", text))


def _plain_rules(text: str, label: str) -> None:
    if not (_flag(text, "isSupportHybrid", "0") and _flag(text, "isMapFlag", "0")):
        raise _setting_layout(f"{label} rules")


def _enabled(value: str, label: str) -> bool:
    if value not in ("0", "1"):
        raise _setting_layout(label)
    return value == "1"


def _rule_domains(rows: list[dict[str, str]], pattern: str, label: str) -> set[str]:
    domains: set[str] = set()
    for row in rows:
        domain = row["domain"]
        if domain in domains or not re.fullmatch(pattern, domain):
            raise _setting_layout(label)
        domains.add(domain)
    return domains


def _main_dhcp(page: DataPage) -> dict[str, Any]:
    rows = page.find("DHCP main pool", ("dhcpmainst",), (), complete=True)
    required = {"enable", "startip", "endip", "leasetime", "DNSServers"}
    if len(rows) != 1 or not required <= rows[0].keys():
        raise _setting_layout("DHCP main pool")
    row = rows[0]
    if len(row) != len(page.declared["dhcpmainst"]):
        raise _setting_layout("DHCP main pool")
    enabled = _enabled(row["enable"], "DHCP main pool")
    start, end = row["startip"], row["endip"]
    if enabled and (not is_ipv4(start) or not is_ipv4(end)):
        raise _setting_layout("DHCP main pool")
    lease = row["leasetime"]
    return {
        "enabled": enabled,
        "pool_start": start or None,
        "pool_end": end or None,
        "lease_time": int(lease) if lease.isdecimal() and len(lease) <= 10 else None,
        "dns": [d for d in re.split(r"[,\s]+", row["DNSServers"]) if d],
        "domain": None,
    }


def _port_range(value: str) -> tuple[int, int]:
    match = re.fullmatch(r"([0-9]{1,5})(?::([0-9]{1,5}))?", value)
    if match:
        start, stop = int(match[1]), int(match[2] or match[1])
        if 1 <= start <= stop <= 65535:
            return start, stop
    raise _setting_layout("port ranges")


def _port_forward(index: int, rule: dict[str, str], ports: dict[str, str]) -> PortForward:
    host = rule["InClient"]
    address = rule["ExternalIP"]
    protocol = ports["Protocol"].lower()
    if protocol == "tcp/udp":
        protocol = "both"
    if (
        not is_ipv4(host)
        or (address and not is_ipv4(address))
        or protocol not in {"tcp", "udp", "both"}
    ):
        raise _setting_layout("port forwarding")
    source_ip, source_ip_end = rule["RemoteHost"], rule["RemoteHostRange"]
    if (source_ip and not is_ipv4(source_ip)) or (
        source_ip_end and (not source_ip or not is_ipv4(source_ip_end))
    ):
        raise _setting_layout("port forwarding source addresses")
    source_ports = ports["ExternalSrcPort"]
    source_start, source_end = _port_range(source_ports) if source_ports else (None, None)
    return PortForward(
        index,
        host,
        *_port_range(ports["InternalPort"]),
        address or None,
        *_port_range(ports["ExternalPort"]),
        protocol,
        rule["Description"],
        _enabled(rule["ProtMapEnabled"], "port forwarding"),
        source_ip=source_ip or None,
        source_ip_end=source_ip_end or None,
        source_port_start=source_start,
        source_port_end=source_end,
    )


def _listed_forwards(
    rules: list[dict[str, str]], ports: dict[str, list[dict[str, str]]]
) -> list[PortForward]:
    return [
        _port_forward(index, rule, port)
        for index, rule in enumerate(rules)
        for port in ports[rule["domain"]]
    ]


def _forward_target(rule: dict[str, str], ports: list[dict[str, str]]) -> dict[str, object]:
    return {
        "wan": rule["domain"].rsplit(".PortMapping.", 1)[0],
        "external_ip": rule["ExternalIP"] or None,
        "destination": rule["InClient"],
        "enabled": rule["ProtMapEnabled"] == "1",
        "source_ip": rule["RemoteHost"] or None,
        "source_ip_end": rule["RemoteHostRange"] or None,
        "ports": [
            {
                "protocol": port["Protocol"].lower(),
                "external": port["ExternalPort"],
                "destination": port["InternalPort"],
                "source": port["ExternalSrcPort"] or None,
            }
            for port in ports
        ],
    }


def _dmz_status(rows: list[dict[str, str]]) -> dict[str, Any]:
    entries = []
    for index, row in enumerate(rows):
        host = row["DMZHostIPAddress"]
        if not is_ipv4(host):
            raise _setting_layout("DMZ host")
        entries.append({"index": index, "host": host, "enabled": _enabled(row["DMZEnable"], "DMZ")})
    return {"entries": entries}


def pick(rows: list[dict[str, str]], *keys: str) -> str:
    """The first non-empty value of any of ``keys`` (case-insensitive) over ``rows``."""
    wanted = [k.lower() for k in keys]
    for key in wanted:
        for row in rows:
            for name, value in row.items():
                if name.lower() == key and value:
                    return value
    return ""


def _band(channel: str) -> str | None:
    number = _int(channel, -1)
    if number < 0:
        return None
    return "2.4GHz" if number <= 14 else "5GHz"


def _ssid_band(port: str) -> str | None:
    """LAN-user ports ``SSID1..4`` are the 2.4 GHz networks, ``SSID5..8`` the 5 GHz ones."""
    match = re.fullmatch(r"SSID(\d+)", port.strip(), re.IGNORECASE)
    if not match:
        return None
    return "2.4GHz" if int(match.group(1)) <= 4 else "5GHz"


def _radio_band(row: dict[str, str]) -> str | None:
    """The band of a ``stWlan`` row: by its network index (``WLANConfiguration.5`` is the first
    5 GHz network), which holds while a radio is off and reports channel 0; else by channel."""
    match = re.search(r"WLANConfiguration\.(\d+)$", row.get("domain", ""))
    if match:
        return "2.4GHz" if int(match.group(1)) <= 4 else "5GHz"
    return _band(row.get("Channel", ""))


def _lead_network(rows: list[dict[str, str]]) -> tuple[dict[str, str] | None, dict[str, str]]:
    """(the first enabled named network or None, the row that speaks for the radio)."""
    first = next((r for r in rows if r.get("enable") == "1" and r.get("ssid")), None)
    return first, first or (rows[0] if rows else {})


def _network(row: dict[str, str]) -> dict[str, Any]:
    """One Wi-Fi network of a ``stWlan`` row: its index (``WLANConfiguration.<n>``), name, state."""
    return {
        "index": _int(row.get("domain", "").rsplit(".", 1)[-1], 0) or None,
        "ssid": row.get("ssid", ""),
        "enabled": row.get("enable") == "1",
    }


def _dev_uptime(page: str) -> int | None:
    """``dev_uptime`` of the device-information page: seconds since the ONT booted."""
    found = re.search(r"dev_uptime\s*=\s*'(\d{1,12})'", page)
    return uptime_seconds(int(found.group(1))) if found else None


class HuaweiHG8xxx(BaseDriver):
    name: ClassVar[str] = "huawei_hg8xxx"
    title: ClassVar[str] = "Huawei GPON ONT gateway (HG8145X6, HG8145V5, HG8245, EG8145, ...)"
    vendor: ClassVar[str] = "Huawei"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.RESERVATIONS,
            Capability.PORT_FORWARD,
            Capability.SETTINGS,
            Capability.LOGIN,
        }
    )
    areas: ClassVar[dict[str, str]] = {
        "wan": "WAN connections: status, address, gateway, DNS (read-only)",
        "lan": "the gateway's own LAN address (read-only)",
        "dhcp": "the LAN DHCP server: on/off, pool, lease time, DNS (read-only)",
        "dmz": "list or remove individual IPv4 DMZ entries",
        "options": "UPnP on/off on supported firmware",
        "wifi-2g": "2.4 GHz radio: networks, channel, standard (read-only)",
        "wifi-5g": "5 GHz radio: networks, channel, standard (read-only)",
        "optical": "GPON optics: link, receive/transmit power, temperature (read-only)",
    }
    unavailable_areas: ClassVar[frozenset[str]] = frozenset(
        {"management", "wps", "firewall", "attack-protection"}
    )
    notes: ClassVar[list[str]] = [
        "changes: UPnP on/off, remove one IPv4 port forward or DMZ entry; preview with --dry-run",
        "settings pages vary by firmware and account; a hidden page is not an empty list",
        "a login ends any other session of that account (a browser on the admin pages is "
        "logged out); router-cli logs out of the session it opened",
        "the login locks after 3 bad attempts: router-cli tries once and keeps one attempt "
        "spare (log in once in a browser to reset the counter)",
        "login: `router login --driver huawei_hg8xxx --host <host> --user <user>` (user "
        "root unless your ISP's firmware says otherwise; the password may be on the label)",
    ]
    # Never spend the last attempts before the lockout: see THE LOCKOUT in the module docs.
    SPARE_ATTEMPTS: ClassVar[int] = 1

    def __init__(self, transport: Transport, credentials: Any = None) -> None:
        super().__init__(transport, credentials)
        self._opened_session = False
        if isinstance(transport, HttpTransport) and transport.cookies is None:
            transport.cookies = CookieJar()

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        try:
            text = transport.get(ROOT)
        except RouterError:
            return None
        page = parse_login_page(text)
        if page is None:
            return None
        return page.model or "Huawei ONT"

    # ── session ──────────────────────────────────────────────────────────────
    def _jar(self) -> CookieJar:
        jar = getattr(self.transport, "cookies", None)
        if not isinstance(jar, CookieJar):
            internal("the Huawei driver needs a transport that can hold a session cookie")
        return jar

    def _session_cookie(self) -> str | None:
        for cookie in self._jar():
            if cookie.name.startswith(SESSION_COOKIE) and "sid=" in (cookie.value or ""):
                return cookie.value
        return None

    def _headers(self) -> tuple[tuple[str, str], ...]:
        # What the page's own scripts send; some firmware refuses a POST without a Referer.
        return (("Referer", self.host + "/"), ("X-Requested-With", "XMLHttpRequest"))

    def _login_page(self) -> LoginPage:
        text = self.transport.get(ROOT)
        page = parse_login_page(text)
        if page is None:
            raise RouterError(
                what=f"{self.host}/ is not a Huawei ONT login page",
                why="no ProductName of the HG8xxx/EG8xxx families and no Huawei login assets",
                how="check the host and driver (`router detect`)",
            )
        return page

    def _seed_cookie(self, language: str) -> None:
        """The cookie the page's script sets before it submits the login form."""
        host = urlsplit(self.host).hostname or ""
        self._jar().set_cookie(
            Cookie(
                version=0,
                name=SESSION_COOKIE,
                value=f"body:Language:{language}:id=-1",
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
        )

    def _check_login_page(self, page: LoginPage) -> None:
        """Refuse a login that cannot work (a flow router-cli does not speak, a lock) or that
        would risk the lockout (the last spare attempt). Raises; returns nothing."""
        reason = page.unsupported_flow
        if reason:
            raise UnsupportedError(
                what=f"this Huawei firmware asks for {reason}",
                why=f"its login page ({page.model or 'ONT'}, config {page.cfg_mode or '?'}) "
                "selects a login flow router-cli does not implement",
                how="log in with a browser; reads of this gateway are not possible from here",
            )
        if page.locked:
            raise NotLoggedInError(
                what="the Huawei gateway has locked its login",
                why=f"too many bad attempts; {page.lock_left_s} s of the lock are left",
                how="wait for the lock to end, then `router login`; do not retry meanwhile",
            )
        if page.attempts_left <= self.SPARE_ATTEMPTS:
            raise NotLoggedInError(
                what="not logging in to the Huawei gateway: its login is nearly locked",
                why=f"{page.bad_attempts} of {page.attempt_limit} bad attempts are on record, and "
                "one more failure would lock the web UI for everyone",
                how="log in once in a browser (that resets the counter), then `router login`",
            )

    def preflight(self) -> str | None:
        page = self._login_page()
        self._check_login_page(page)
        return (
            f"{self.vendor} {page.model or 'ONT'}: the gateway locks its login after "
            f"{page.attempt_limit} bad attempts ({page.bad_attempts} so far); router-cli sends "
            "your password once and never retries"
        )

    def login(self, user: str, password: str) -> None:
        with login_guard():
            self._login_attempt(user, password)

    def _login_attempt(self, user: str, password: str) -> None:
        page = self._login_page()
        self._check_login_page(page)
        self._jar().clear()
        token = self._token()
        self._seed_cookie(page.language)
        fields = (
            ("UserName", user),
            ("PassWord", js_base64(password)),
            ("Language", page.language),
            ("x.X_HW_Token", token),
        )
        request = HttpRequest(
            "POST",
            LOGIN_PATH,
            kind="login",
            fields=fields,
            secret_fields=frozenset({"PassWord", "x.X_HW_Token"}),
            headers=self._headers(),
        )
        try:
            self.transport.send(request)
        except RouterError as exc:
            raise NotLoggedInError(
                what="the Huawei gateway refused the login request",
                why=exc.what,
                how="check the host and driver (`router detect`); a firmware that binds the "
                "login token to one TCP connection cannot be used from here",
            ) from exc
        if self._session_cookie() is None:
            raise self._rejected(page)
        self._opened_session = True

    def _token(self) -> str:
        text = self.transport.send(
            HttpRequest("POST", TOKEN_PATH, kind="login", headers=self._headers())
        )
        token = text.replace("\ufeff", "").strip()
        if not _TOKEN_OK.fullmatch(token):
            raise RouterError(
                what="the Huawei gateway gave no login token",
                why=f"{TOKEN_PATH} answered {len(token)} characters that are not a token",
                how="check the host and driver (`router detect`)",
            )
        return token

    def _rejected(self, before: LoginPage) -> RouterCliError:
        """The error for a login that set no session cookie, from what the login page says now
        (``before`` is what it said when the login started)."""
        how = (
            "check the user name and password (the device label, or your ISP's); router-cli "
            "does not retry"
        )
        try:
            after = self._login_page()
        except RouterCliError:
            return NotLoggedInError(
                what="the Huawei gateway rejected the login",
                why="it set no session cookie",
                how=how,
            )
        if after.locked:
            why = f"it is now locked for {after.lock_left_s} s ({after.bad_attempts} bad attempts)"
        else:
            why = f"{after.bad_attempts} of {after.attempt_limit} bad attempts before it locks"
        if not after.locked and after.bad_attempts == before.bad_attempts:
            # a wrong password is counted; this one was not, so it may not have been one
            why += "; the count did not move, so this may not be a wrong password"
            how += (
                ". If the password is right, this firmware answers a login differently from the "
                "documented HG8145 flow: report the model (`router detect --json`)"
            )
        return NotLoggedInError(what="the Huawei gateway rejected the login", why=why, how=how)

    def session_active(self) -> bool:
        return self._session_cookie() is not None

    def end_session(self) -> bool:
        if not self._opened_session:
            return False
        self._opened_session = False
        try:
            token = self.transport.send(
                HttpRequest("POST", SESSION_TOKEN_PATH, kind="read", headers=self._headers())
            )
            self.transport.send(
                HttpRequest(
                    "POST",
                    LOGOUT_PATH,
                    kind="logout",
                    fields=(("x.X_HW_Token", token.replace("\ufeff", "").strip()),),
                    secret_fields=frozenset({"x.X_HW_Token"}),
                    headers=self._headers(),
                )
            )
        except RouterCliError:
            return False  # best effort: the gateway times the session out by itself
        finally:
            self._jar().clear()
        return True

    def _ensure_session(self) -> None:
        if self._session_cookie() is not None:
            return
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no active admin session on the Huawei gateway",
                why="its admin pages need a login and no credentials are stored",
                how=f"run `router login --driver {self.name} --host {self.bare_host}`",
            )
        self.login(*creds)

    def _session_expired(self, denied_path: str) -> bool:
        # Unlike optional pages, device information is available to a regular login.
        if denied_path == DEVICE_INFO:
            return True
        try:
            text = self.transport.send(HttpRequest("GET", DEVICE_INFO, headers=self._headers()))
        except RouterError as exc:
            return bool(_AUTH_REFUSED.search(exc.what))
        return parse_login_page(text) is not None

    def _read(self, path: str, post: bool = False) -> str:
        """Retry a read on session expiry, not on an account's page restriction."""
        for attempt in (0, 1):
            self._ensure_session()
            request = HttpRequest("POST" if post else "GET", path, headers=self._headers())
            try:
                text = self.transport.send(request)
            except RouterError as exc:
                if not _AUTH_REFUSED.search(exc.what):
                    raise
                if attempt == 0 and self._session_expired(path):
                    self._jar().clear()
                    continue
                raise RouterError(
                    what=f"the Huawei gateway refuses this account the page {path}",
                    why="HTTP 401/403; the provider firmware may hide this page for this account",
                    how=f"log in as the admin account: `router login --driver {self.name} "
                    f"--host {self.bare_host} --user <admin user>`",
                ) from exc
            if parse_login_page(text) is None:
                return text
            self._jar().clear()
        raise NotLoggedInError(
            what="the Huawei gateway keeps showing its login page",
            why=f"{path} was answered with the login form right after a login",
            how="another client may have logged in as the same account; try again",
        )

    # ── reads ────────────────────────────────────────────────────────────────
    def _device_info(self) -> tuple[RouterInfo, int | None]:
        text = self._read(DEVICE_INFO)
        rows = parse_data_page(text).find(
            "device information", ("stDeviceInfo", "DeviceInfo"), ("ModelName",)
        )
        info = RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=pick(rows, "ModelName", "ProductClass"),
            vendor=self.vendor,
            firmware=pick(rows, "SoftwareVersion"),
            hardware=pick(rows, "HardwareVersion"),
            serial=pick(rows, "SerialNumber"),
        )
        return info, _dev_uptime(text)

    def info(self) -> RouterInfo:
        return self._device_info()[0]

    def uptime_s(self) -> int | None:
        return _dev_uptime(self._read(DEVICE_INFO))

    def status(self) -> Status:
        info, uptime = self._device_info()
        unavailable: list[str] = []
        extra: dict[str, Any] = {}

        def section(label: str, read: Callable[[], Any]) -> Any:
            try:
                return read()
            except RouterError as exc:  # a page that differs: say so, keep the rest
                unavailable.append(f"{label}: {exc.what}")
                return None

        connections = section("wan", self._wan_connections)
        if connections is not None:
            extra["wan_connections"] = connections
        lan = section("lan", self._lan)
        optical = section("optical", self._optical)
        if optical is not None:
            extra["optical"] = optical
        if unavailable:
            extra["unavailable"] = unavailable
        return Status(
            router=info,
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            wan=_internet_wan(connections) if connections else None,
            lan_ip=lan["ip"] if lan else None,
            extra=extra,
        )

    def _lan_users(self) -> list[dict[str, str]]:
        page = parse_data_page(self._read(LAN_USERS))
        return page.find("connected devices", ("USERDevice",), ("IpAddr", "MacAddr"))

    def devices(self) -> list[Device]:
        radios = self._wifi_stations()
        out: list[Device] = []
        for row in self._lan_users():
            mac_text = row.get("MacAddr", "")
            if not is_mac(mac_text) or row.get("DevStatus", "").lower() != "online":
                continue
            mac = normalize_mac(mac_text)
            port = row.get("Port", "")
            band = _ssid_band(port)
            station = radios.get(mac, {})
            ip = row.get("IpAddr", "")
            out.append(
                Device(
                    mac=mac,
                    ip=ip if is_ipv4(ip) else None,
                    hostname=row.get("HostName") or None,
                    interface="wifi" if band else "lan",
                    band=band,
                    rssi_dbm=_rssi(station.get("X_HW_RSSI")),
                    static_ip=row.get("IpType", "").lower() == "static",
                )
            )
        return out

    def _wifi_stations(self) -> dict[str, dict[str, str]]:
        """Associated Wi-Fi stations by MAC; empty when the page is not there."""
        try:
            page = parse_data_page(self._read(WLAN_CLIENTS, post=True))
            rows = page.find(
                "Wi-Fi clients",
                ("stAssociatedDevice",),
                ("AssociatedDeviceMACAddress",),
            )
        except RouterError:
            return {}
        return {
            normalize_mac(row["AssociatedDeviceMACAddress"]): row
            for row in rows
            if is_mac(row.get("AssociatedDeviceMACAddress", ""))
        }

    def reservations(self) -> list[Reservation]:
        page = parse_data_page(self._read(DHCP_STATIC))
        rows = page.find("static DHCP", ("stDhcp",), ("ipAddress", "macAddress"), complete=True)
        return [
            Reservation(normalize_mac(row["macAddress"]), row["ipAddress"])
            for row in rows
            if row.get("Enable", "1").lower() not in {"0", "false"}
            and is_mac(row.get("macAddress", ""))
            and is_ipv4(row.get("ipAddress", ""))
        ]

    def leases(self) -> list[Lease]:
        users = self._lan_users()
        out: dict[str, Lease] = {}
        for row in users:
            if not is_mac(row.get("MacAddr", "")) or not is_ipv4(row.get("IpAddr", "")):
                continue
            mac = normalize_mac(row["MacAddr"])
            static = row.get("IpType", "").lower() == "static"
            out[mac] = Lease(
                mac=mac,
                ip=row["IpAddr"],
                hostname=row.get("HostName") or None,
                kind="static" if static else "dynamic",
                active=row.get("DevStatus", "").lower() == "online",
            )
        for reservation in self.reservations():
            seen = out.get(reservation.mac)
            out[reservation.mac] = Lease(
                mac=reservation.mac,
                ip=reservation.ip,
                hostname=seen.hostname if seen else None,
                kind="reservation",
                active=seen.active if seen else False,
            )
        return list(out.values())

    # ── settings areas ───────────────────────────────────────────────────────
    def area_keys(self, area: str) -> list[SettingSpec]:
        if area == "dmz":
            return [
                SettingSpec("entries", "DMZ rules: number, host address, enabled", writable=False),
                SettingSpec("remove", "one rule number from `router dmz list`"),
            ]
        if area == "options":
            return [
                SettingSpec("upnp", "turn UPnP on or off on both instances"),
                SettingSpec("main", "main UPnP instance enabled", writable=False),
                SettingSpec("secondary", "secondary UPnP instance enabled", writable=False),
            ]
        keys = {
            "wan": {
                "connections": "every WAN connection: name, service, status, address",
                "ipv4": "address of the internet connection",
                "netmask": "its netmask",
                "gateway": "its gateway",
                "dns": "its DNS servers",
                "status": "its connection status",
            },
            "lan": {"ip": "the gateway's LAN address", "netmask": "its netmask"},
            "dhcp": {
                "enabled": "DHCP server on/off",
                "pool_start": "first address of the pool",
                "pool_end": "last address of the pool",
                "lease_time": "lease time in seconds",
                "dns": "DNS servers handed to clients",
                "domain": "LAN domain name",
            },
            "optical": {
                "link": "optical link status",
                "rx_dbm": "received optical power (dBm)",
                "tx_dbm": "transmitted optical power (dBm)",
                "temperature_c": "optics temperature (°C)",
            },
        }
        radio = {
            "enabled": "radio on/off",
            "ssid": "name of the first enabled network",
            "channel": "channel",
            "auto_channel": "automatic channel selection",
            "mode": "802.11 standard",
            "networks": "every network of the radio: index, ssid, enabled",
        }
        if area in ("wifi-2g", "wifi-5g"):
            table = radio
        elif area in keys:
            table = keys[area]
        else:
            return super().area_keys(area)
        return [SettingSpec(key, text, writable=False) for key, text in table.items()]

    def read_area(self, area: str, show_secrets: bool = False) -> dict[str, Any]:
        readers: dict[str, Callable[[], dict[str, Any]]] = {
            "wan": self._wan,
            "lan": self._lan,
            "dhcp": self._dhcp,
            "dmz": self._dmz,
            "options": self._upnp,
            "wifi-2g": lambda: self._radio("2.4GHz"),
            "wifi-5g": lambda: self._radio("5GHz"),
            "optical": self._optical,
        }
        if area not in readers:
            return super().read_area(area, show_secrets)
        return readers[area]()

    def plan_area(self, area: str, changes: dict[str, str]) -> WritePlan:
        if area == "options" and changes.keys() == {"upnp"}:
            return huawei_write.set_upnp(self._upnp_page, self._headers(), changes["upnp"])
        if area == "dmz":
            index = changes.get("remove", "")
            if len(changes) != 1 or not re.fullmatch(r"[0-9]{1,9}", index):
                raise UsageError(
                    what="Huawei DMZ removal needs one rule number",
                    how="run `router dmz list`, then `router dmz set remove=<number> --dry-run`",
                )
            return self._plan_dmz_remove(int(index))
        return super().plan_area(area, changes)

    def _upnp_page(self) -> str:
        return self._read(huawei_write.UPNP)

    def _upnp(self) -> dict[str, bool | None]:
        return huawei_write.upnp_status(huawei_write.upnp_flags(self._upnp_page()))

    def _wan(self) -> dict[str, Any]:
        connections = self._wan_connections()
        wan = _internet_wan(connections)
        status = next((c["status"] for c in connections if c["internet"]), "")
        return {
            "connections": connections,
            "ipv4": wan.ipv4 if wan else None,
            "netmask": wan.netmask if wan else None,
            "gateway": wan.gateway if wan else None,
            "dns": wan.dns if wan else [],
            "status": status or None,
        }

    def _wan_connections(self) -> list[dict[str, Any]]:
        fields = self._read(WAN_FIELDS)
        page = parse_data_page(self._read(WAN_LIST, post=True), signatures=fields)
        rows = [row for rows in page.rows.values() for row in rows]
        if any(page.unparsed.values()):
            raise _differs(
                "the Huawei WAN page has unreadable connection records",
                "the connection rows contain fields that are not plain strings",
            )
        if not rows and not page.declared:
            raise _differs(
                "the Huawei WAN pages have an unexpected layout",
                "neither page declares any connection record",
            )
        out: list[dict[str, Any]] = []
        for row in rows:
            name = pick([row], "Name", "ConnectionName")
            service = pick([row], "ServiceList", "X_HW_SERVICELIST")
            out.append(
                {
                    "name": name,
                    "service": service,
                    "internet": "INTERNET" in (service + " " + name).upper(),
                    "status": pick([row], "ConnectionStatus", "Status"),
                    "ip": pick([row], "ExternalIPAddress", "IPAddress"),
                    "netmask": pick([row], "SubnetMask"),
                    "gateway": pick([row], "DefaultGateway", "Gateway"),
                    "dns": [d for d in re.split(r"[,\s]+", pick([row], "DNSServers", "DNS")) if d],
                }
            )
        return out

    def _lan(self) -> dict[str, Any]:
        page = parse_data_page(self._read(LAN_CONFIG))
        rows = page.find("LAN", ("stipaddr",), ("ipaddr", "subnetmask"))
        own = next((r for r in rows if r.get("ipaddr") == self.bare_host), rows[0] if rows else {})
        return {"ip": own.get("ipaddr") or None, "netmask": own.get("subnetmask") or None}

    def _dhcp(self) -> dict[str, Any]:
        page = parse_data_page(self._read(LAN_CONFIG))
        if "dhcpmainst" in page.declared:
            return _main_dhcp(page)
        rows = [row for rows in page.rows.values() for row in rows]
        pool = pick(rows, "MinAddress")
        if not pool and not pick(rows, "DHCPServerEnable"):
            raise _differs(
                "the Huawei LAN page has no DHCP server record",
                "no row carries DHCPServerEnable or MinAddress",
            )
        enable = pick(rows, "DHCPServerEnable")
        lease = pick(rows, "DHCPLeaseTime")
        return {
            "enabled": enable == "1" if enable else None,
            "pool_start": pool or None,
            "pool_end": pick(rows, "MaxAddress") or None,
            "lease_time": int(lease) if lease.isdigit() else None,
            "dns": [d for d in re.split(r"[,\s]+", pick(rows, "DNSServers")) if d],
            "domain": pick(rows, "DomainName") or None,
        }

    def _forward_records(
        self,
    ) -> tuple[str, list[dict[str, str]], dict[str, list[dict[str, str]]]]:
        switch = self._read(PORT_MAPPING)
        if not (_flag(switch, "PORTMAPPING_ENHANCED", "1") and _flag(switch, "tedataGuide", "0")):
            raise _setting_layout("port forwarding menu")
        text = self._read(PORT_MAPPING_ENHANCED)
        _plain_rules(text, "port forwarding")
        rule_fields = (
            "domain",
            "ProtMapEnabled",
            "RemoteHost",
            "RemoteHostRange",
            "OperateRule",
            "InClient",
            "Description",
            "ExternalIP",
        )
        port_fields = (
            "domain",
            "Protocol",
            "InternalPort",
            "ExternalPort",
            "ExternalSrcPort",
            "flag",
        )
        rules = _rule_array(text, "WanIPPortMapping", "stPortMap", rule_fields)
        rules += _rule_array(text, "WanPPPPortMapping", "stPortMap", rule_fields)
        domains = _rule_domains(rules, _FORWARD_INSTANCE, "port forwarding")
        ports = _rule_array(text, "WanIPPortMappingPortList", "stPortMappingPortList", port_fields)
        ports += _rule_array(
            text, "WanPPPPortMappingPortList", "stPortMappingPortList", port_fields
        )
        _rule_domains(ports, _PORT_INSTANCE, "port forwarding port list")
        by_rule: dict[str, list[dict[str, str]]] = {domain: [] for domain in domains}
        for port in ports:
            owner = port["domain"].rsplit(".X_HW_Portlist.", 1)[0]
            if owner not in by_rule:
                raise _setting_layout("port forwarding port list")
            by_rule[owner].append(port)
        if any(not group for group in by_rule.values()):
            raise _setting_layout("port forwarding port list")
        return text, rules, by_rule

    def port_forwards(self) -> list[PortForward]:
        _, rules, ports = self._forward_records()
        return _listed_forwards(rules, ports)

    def plan_port_forward_remove(self, index: int | None) -> WritePlan:
        if index is None:
            raise UnsupportedError(
                what="clearing port forwarding is not offered to this account",
                how="list the rules, then use `router port-forward rm <number> --dry-run`",
            )
        text, rules, ports = self._forward_records()
        _listed_forwards(rules, ports)

        def identities(
            rows: list[dict[str, str]], groups: dict[str, list[dict[str, str]]]
        ) -> list[huawei_write.RuleIdentity]:
            return [huawei_write.rule_identity(row, groups[row["domain"]]) for row in rows]

        def readback() -> tuple[list[huawei_write.RuleIdentity], object]:
            _, current, current_ports = self._forward_records()
            return identities(current, current_ports), _listed_forwards(current, current_ports)

        return huawei_write.delete_rule(
            text=text,
            host=self.host,
            page=PORT_MAPPING_ENHANCED,
            label="port forwarding rule",
            selector="portMappingInstrml",
            index=index,
            domains=[row["domain"] for row in rules],
            identities=identities(rules, ports),
            headers=self._headers(),
            read_rules=readback,
            preview=lambda i: _forward_target(rules[i], ports[rules[i]["domain"]]),
        )

    def _dmz_records(self) -> tuple[str, list[dict[str, str]]]:
        text = self._read(DMZ_PAGE)
        _plain_rules(text, "DMZ")
        fields = ("domain", "DMZEnable", "DMZHostIPAddress", "flag")
        rows = _rule_array(text, "IpDmzInfo", "stDMZInfo", fields)
        rows += _rule_array(text, "PppDmzInfo", "stDMZInfo", fields)
        _rule_domains(rows, rf"{_WAN_INSTANCE}\.X_HW_DMZ", "DMZ")
        return text, rows

    def _dmz(self) -> dict[str, Any]:
        _, rows = self._dmz_records()
        return _dmz_status(rows)

    def _plan_dmz_remove(self, index: int) -> WritePlan:
        text, rows = self._dmz_records()
        _dmz_status(rows)

        def readback() -> tuple[list[huawei_write.RuleIdentity], object]:
            _, current = self._dmz_records()
            return [huawei_write.rule_identity(row, []) for row in current], _dmz_status(current)

        return huawei_write.delete_rule(
            text=text,
            host=self.host,
            page=DMZ_PAGE,
            label="DMZ entry",
            selector="dmzInstrml",
            index=index,
            domains=[row["domain"] for row in rows],
            identities=[huawei_write.rule_identity(row, []) for row in rows],
            headers=self._headers(),
            read_rules=readback,
            preview=lambda i: {
                "wan": rows[i]["domain"].removesuffix(".X_HW_DMZ"),
                "destination": rows[i]["DMZHostIPAddress"],
                "enabled": rows[i]["DMZEnable"] == "1",
            },
        )

    def _radio(self, band: str) -> dict[str, Any]:
        page = parse_data_page(self._read(WLAN_INFO))
        rows = page.find("Wi-Fi", ("stWlan",), ("ssid", "Channel"))
        mine = [r for r in rows if _radio_band(r) == band]
        first, lead = _lead_network(mine)
        return {
            "enabled": first is not None,
            "ssid": lead.get("ssid") or None,
            "channel": _int(lead.get("Channel", ""), 0) or None,
            "auto_channel": lead.get("AutoChannelEnable") == "1" if lead else None,
            "mode": lead.get("X_HW_Standard") or None,
            "networks": [_network(r) for r in mine if r.get("ssid")],
        }

    def _optical(self) -> dict[str, Any]:
        page = parse_data_page(self._read(OPTICS))
        rows = page.find("optical", ("stOpticInfo",), ("LinkStatus",))
        return {
            "link": pick(rows, "LinkStatus") or None,
            "rx_dbm": _number(pick(rows, "revOpticPower")),
            "tx_dbm": _number(pick(rows, "transOpticPower")),
            "temperature_c": _number(pick(rows, "temperature")),
        }


def _rssi(text: str | None) -> int | None:
    value = _number(text)
    return int(value) if value is not None else None


def _internet_wan(connections: list[dict[str, Any]]) -> WanInfo | None:
    """The internet connection among the WAN connections (the first, if none says INTERNET)."""
    chosen = next(
        (c for c in connections if c["internet"]), connections[0] if connections else None
    )
    if chosen is None:
        return None
    return WanInfo(
        ipv4=chosen["ip"] or None,
        netmask=chosen["netmask"] or None,
        gateway=chosen["gateway"] or None,
        dns=list(chosen["dns"]),
    )
