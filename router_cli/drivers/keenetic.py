"""keenetic — Keenetic / Zyxel Keenetic routers (NDMS, KeeneticOS) through the RCI JSON API.

WHAT IT IS
    The web UI of a Keenetic talks to ``/rci/``, a JSON mirror of the router's command-line
    tree: ``GET /rci/show/<command path>`` reads operational state, ``GET /rci/<config path>``
    reads the running configuration, ``POST /rci/`` takes a command object or an array of them.
    The vendor documents the CLI (the "Command Reference Guide"); the JSON mapping of a command
    is a path through the same tree, ``no <command>`` being ``{"no": true}``. The login scheme
    and the response shapes below come from the public protocol descriptions of open-source
    clients (MIT/Apache projects named in ``docs/drivers/keenetic.md``); nothing is copied.

LOGIN (challenge-response, ``ndw2``)
    ``GET /auth`` answers 401 with ``X-NDM-Realm``, ``X-NDM-Challenge`` and a session cookie
    (its NAME is random, so the transport's cookie jar carries it). The client proves the
    password without sending it::

        md5 = md5_hex(login ":" realm ":" password)
        key = sha256_hex(challenge + md5)
        POST /auth {"login": login, "password": key}      -> 200, the cookie is now a session

    The 401 of ``GET /auth`` is also the DETECTION: only a Keenetic names ``X-NDM-Realm`` there,
    so ``probe`` needs no credentials and sends one GET.

    KeeneticOS 5.2 adds ``ndw4`` (SCRAM over SHA3-512 with Argon2id) next to ``ndw2``. The
    standard library has no Argon2, so this driver speaks ``ndw2`` only: a router that offers
    nothing else is refused up front (``preflight``/``login``), and a refused password on a
    router that also offers ``ndw4`` says it may be the scheme, not the password.

THE LOCKOUT
    Repeated failed logins make the router stop answering that address for a while. One login
    request is sent per command and never retried; a session lasts 300 s idle, and the driver
    logs in again ONCE if a read comes back 401 (a refused login is remembered, so no read
    ever sends a second one). A 200 to the login POST proves nothing: ``login`` then reads
    ``/rci/show/version`` and needs a JSON object, else nothing is stored. Sessions are per
    cookie, not global, so there is no logout to send (``end_session`` stays the base no-op).

SHAPES (all JSON; repeated records may arrive as a list or, when there is only one, as an object)
    ``show/version``            model, hw_id, title/release, vendor
    ``show/system``             hostname, uptime (seconds, possibly as a string)
    ``show/interface``          {"<Name>": {type, mac, address, mask, link, state, ...}}
    ``show/ip/hotspot``         {"host": [{mac, ip, name, hostname, active, ap, rssi, ...}]}
    ``show/ip/dhcp/bindings``   {"lease": [{mac, ip, hostname, expires}]}; ``expires`` is
                                seconds left, or "infinity" for a reservation
    ``ip/dhcp/host``            the configured static bindings [{mac, ip}]
    ``show/associations``       {"station": [{mac, ap, rssi, txrate, mode, uptime}]}
    ``show/mws/member``         the Wi-Fi System (mesh) members [{mac, cid, model, ip, ...}]

    The router often answers HTTP 200 with the failure inside the body
    (``{"status":[{"status":"error",...}]}``) and a wrong field name in a write is a silent
    no-op: every read and every write answer is checked for an ``error`` status.

WRITES
    Static DHCP bindings only: ``ip dhcp host`` (``{"ip":{"dhcp":{"host":{"mac","ip"}}}}``,
    removed with ``"no": true``) and a name through ``known host``; the answer is checked, the
    binding is read back (a 200 can hide a refused or ignored change; nothing half-applied is
    saved), then ``system configuration save`` is sent and its acknowledgement checked.
    The plan is marked ``verified=False``: the shape is the documented CLI mapped by the RCI
    rule and agrees across several public clients, but no capture from a real router was
    available.

HISTORY / ASSUMPTIONS
    Verified against synthetic fixtures only (``tests/fixtures/keenetic``); no Keenetic was
    available. The HTTP error of a 401 had to carry its headers: see ``http.HttpStatusError``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from http.cookiejar import CookieJar
from typing import Any, ClassVar

from .._errors import (
    MissingTargetError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UnsupportedError,
    UsageError,
    internal,
)
from ..http import HttpRequest, HttpStatusError, HttpTransport, Transport
from ..models import (
    Device,
    Lease,
    Reservation,
    RouterInfo,
    Status,
    WanInfo,
    format_uptime,
    is_mac,
    normalize_mac,
    validate_ipv4,
)
from .base import BaseDriver, Capability, Deferred, Step, WritePlan

AUTH = "/auth"
RCI = "/rci/"
NO_MAC = "00:00:00:00:00:00"
NO_IP = "0.0.0.0"
NDW2 = "x-ndw2-interactive"
NDW4 = "x-ndw4-interactive"
_SCHEME = re.compile(r"\bx-ndw\d+-interactive\b")
SAVE: dict[str, Any] = {"system": {"configuration": {"save": {}}}}


@dataclass(frozen=True)
class Challenge:
    """What ``GET /auth`` says (401) before a login."""

    realm: str
    challenge: str
    ndw4_offered: bool

    @property
    def shown(self) -> str:
        """The realm for a terminal (the raw one is what the proof is computed from)."""
        return _text(self.realm) or ""

    @property
    def usable(self) -> bool:
        """Whether the ndw2 proof can be computed (and was not withdrawn for ndw4 only)."""
        return bool(self.realm and self.challenge)


@dataclass
class MeshMember:
    """One member of the router's Wi-Fi System (mesh), from ``show mws member``."""

    mac: str
    ip: str | None = None
    name: str | None = None
    model: str | None = None
    firmware: str | None = None
    mode: str | None = None  # "extender" for a satellite
    cid: str | None = None


def challenge_key(user: str, password: str, challenge: Challenge) -> str:
    """The ``ndw2`` login proof: ``sha256(challenge + md5(user:realm:password))``, hex."""
    md5 = hashlib.md5(
        f"{user}:{challenge.realm}:{password}".encode(), usedforsecurity=False
    ).hexdigest()
    return hashlib.sha256((challenge.challenge + md5).encode()).hexdigest()


def read_challenge(exc: HttpStatusError) -> Challenge | None:
    """The challenge in a 401 of ``/auth``; None when the answer is not a Keenetic's."""
    realm = exc.header("x-ndm-realm")
    challenge = exc.header("x-ndm-challenge")
    # scheme tokens only: a quoted realm of some other box may contain anything
    www = re.sub(r'"[^"]*"', '""', " ".join(exc.header_all("www-authenticate")).lower())
    schemes = set(_SCHEME.findall(www))
    if exc.status != 401 or not (realm or schemes):
        return None
    ndw4_only = NDW4 in schemes and NDW2 not in schemes
    return Challenge(realm or "", "" if ndw4_only else (challenge or ""), NDW4 in schemes)


def parse(text: str) -> Any:
    """``json.loads`` whose every failure is a ``ValueError`` (absurd nesting is one too)."""
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc


def rci_ack(text: str) -> bool:
    """Whether an RCI answer holds a status record (``{"status": [...]}``) anywhere: what a
    ``system configuration save`` is answered with."""
    try:
        stack: list[Any] = [parse(text)]
    except ValueError:
        return False
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if isinstance(node.get("status"), list) and node["status"]:
                return True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


def rci_error(text: str) -> str | None:
    """The message of the first ``"status": "error"`` record anywhere in an RCI answer."""
    try:
        data = parse(text) if text.strip() else None
    except ValueError:
        return None
    stack: list[Any] = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("status") == "error":
                return str(node.get("message") or node.get("code") or "error")
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return None


def rows(data: Any, key: str) -> list[dict[str, Any]]:
    """Records of an RCI answer: a list, ``{key: [..]}``, or ``{key: {..}}`` for a single one."""
    if isinstance(data, dict):
        data = [data] if "mac" in data else data.get(key, [])
    if isinstance(data, dict):
        data = [data]
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def records(data: Any, key: str, what: str) -> list[dict[str, Any]]:
    """The records of a list read, strictly: an empty list is an empty table, but a blank or
    null answer, a null ``key`` or an unrelated object is an error. (A poll acting on "nothing
    there" would clear the inventory's reservations or mark every device offline.)"""
    if isinstance(data, dict) and "mac" not in data and data:
        data = data.get(key)  # None (absent or null) is not a table
        ok = isinstance(data, (list, dict))
    else:
        ok = isinstance(data, (list, dict))
    if ok and isinstance(data, list):
        ok = all(isinstance(row, dict) for row in data)
    if not ok:
        raise RouterError(
            what=f"the Keenetic's {what} is not in a recognised shape",
            why=_text(json.dumps(data)[:120]) or "",
            how="nothing was changed; is this a Keenetic behind a proxy?",
        )
    return rows(data, key)


def _first(value: int | None, fallback: int | None) -> int | None:
    return fallback if value is None else value


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() in {"yes", "true", "1", "up"})


SESSION_FRESH_S = 120  # sessions last 300 s idle; a 401 sooner than this is a permission
MAX_UPTIME_S = 100 * 366 * 86400  # a boot date older than that is nobody's router
_LIMIT = 10**12  # far beyond any uptime, rate or signal a router reports


def _int(value: Any) -> int | None:
    """A whole number from an int, float or numeric string; None for anything else, including
    non-finite or absurd values (the router's JSON is not trusted to be sane)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        if len(value) > 24 or not re.fullmatch(r"-?\d+(\.\d+)?", value.strip()):
            return None
        value = float(value)
    if isinstance(value, int):
        return value if abs(value) < _LIMIT else None
    if isinstance(value, float) and math.isfinite(value) and abs(value) < _LIMIT:
        return int(value)
    return None


def _text(value: Any) -> str | None:
    """A trimmed string without control characters (names reach a terminal table)."""
    text = "".join(c for c in str(value) if c.isprintable()).strip() if value is not None else ""
    return text or None


def _ip(value: Any) -> str | None:
    """A client's IPv4 address; None for "0.0.0.0" (no lease yet) and anything that is not
    one (a name would dodge the checks that protect the gateway)."""
    text = _text(value)
    try:
        ip = ipaddress.IPv4Address(text or "")
    except ValueError:
        return None
    return None if str(ip) == NO_IP else str(ip)


def _mac(value: Any) -> str | None:
    text = _text(value)
    if text is None or not is_mac(text):
        return None
    mac = normalize_mac(text)
    return None if mac == NO_MAC else mac


def _band(channel: int | None) -> str | None:
    if channel is None:
        return None
    if 1 <= channel <= 14:
        return "2.4GHz"
    return "5GHz" if channel >= 32 else None


def _expiry(value: Any) -> str | None:
    seconds = _int(value)
    if seconds is None or not 0 < seconds < 10 * 366 * 86400:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + seconds))


def _is_reservation(row: dict[str, Any]) -> bool:
    return str(row.get("expires", "")).lower() == "infinity"


def _check_answer(_transport: Transport, previous: str) -> list[HttpRequest]:
    """After each write request: fail loudly when the router answered 200 with an error in
    the body, or with something that is not RCI JSON. (A dry run never executes a plan.)"""
    try:
        parse(previous)
    except ValueError as exc:
        raise RouterError(
            what="the Keenetic's answer to the change is not RCI JSON",
            why=_text(previous[:120]) or "an empty answer",
            how="a proxy or captive page may sit in front of the router; it is not known "
            "whether anything changed - check `router leases`",
        ) from exc
    message = rci_error(previous)
    if message:
        raise RouterError(
            what="the Keenetic refused the change",
            why=_text(message) or "",
            how="a command of the batch that was accepted may be live but unsaved (a reboot "
            "undoes it): check `router leases` and the router's own log",
        )
    return []


def _check_save(transport: Transport, previous: str) -> list[HttpRequest]:
    """The same check for ``system configuration save``, worded for what is then true: the
    change is live and will not survive a reboot."""
    try:
        _check_answer(transport, previous)
        if not rci_ack(previous):
            raise RouterError(what="the save was not acknowledged", why=_text(previous[:120]) or "")
    except RouterError as exc:
        raise RouterError(
            what="the change is active on the Keenetic but saving it failed",
            why=exc.why or exc.what,
            how="a reboot undoes it until it is saved: run the command again (a reservation "
            "is re-applied and saved), or for a removal run `system configuration save` on "
            "the router",
        ) from exc
    return []


class Keenetic(BaseDriver):
    name: ClassVar[str] = "keenetic"
    title: ClassVar[str] = "Keenetic / Zyxel Keenetic (NDMS RCI JSON API)"
    vendor: ClassVar[str] = "Keenetic"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.RESERVE,
            Capability.LOGIN,
        }
    )
    reservation_names: ClassVar[bool] = True  # the name is a `known host` record
    notes: ClassVar[list[str]] = [
        "needs stored credentials (`router login --driver keenetic`): a challenge-response "
        "login (md5 + sha256); KeeneticOS 5.2's ndw4-only login (Argon2) is not supported",
        "reads: /rci/show/{version,system,interface,ip/hotspot,ip/dhcp/bindings,associations,"
        "mws/member} and /rci/ip/dhcp/host; writes: static DHCP bindings only",
        "one login attempt per command and no retries: the router blocks an address that "
        "fails repeatedly",
        "verified against fixtures only; no Keenetic was available while writing it",
    ]

    def __init__(self, transport: Transport, credentials: Any = None) -> None:
        super().__init__(transport, credentials)
        self._logged_in = False
        self._refused: RouterCliError | None = None
        self._clock = time.monotonic
        self._last_ok = -math.inf
        if isinstance(transport, HttpTransport) and transport.cookies is None:
            transport.cookies = CookieJar()

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        """``GET /auth``: a Keenetic answers 401 and names its realm; nothing else does."""
        try:
            transport.get(AUTH)
        except HttpStatusError as exc:
            found = read_challenge(exc)
            return (found.shown or "Keenetic") if found else None
        except RouterError:
            return None  # no /auth here (404): some other family
        return None

    # ── session ──────────────────────────────────────────────────────────────
    def _jar(self) -> CookieJar | None:
        jar = getattr(self.transport, "cookies", None)
        return jar if isinstance(jar, CookieJar) else None

    def _challenge(self) -> Challenge:
        """The login challenge of ``GET /auth`` (a 401). Anything else is not a login this
        driver can complete, and no password is sent."""
        try:
            self.transport.get(AUTH)
        except HttpStatusError as exc:
            found = read_challenge(exc)
            if found is None:
                raise RouterError(
                    what=f"{self.host}/auth is not a Keenetic login",
                    why=f"HTTP {exc.status} without X-NDM-Realm or an x-ndw* scheme",
                    how="check the host and driver (`router detect`)",
                ) from exc
            if found.usable:
                return found
            if found.ndw4_offered:
                raise UnsupportedError(
                    what="this Keenetic only offers the ndw4 login (KeeneticOS 5.2+)",
                    why="ndw4 is SCRAM over SHA3-512 with Argon2id; router-cli has no "
                    "third-party dependencies and the standard library has no Argon2",
                    how="use the router's web UI or app, or an account/firmware that still "
                    "accepts the ndw2 login",
                ) from exc
            raise RouterError(
                what="the Keenetic sent no login challenge",
                why="X-NDM-Realm or X-NDM-Challenge is missing (a KeenDNS address does that)",
                how="use the router's LAN address",
            ) from exc
        raise NotLoggedInError(
            what=f"{self.host}/auth answers without asking for a login",
            why="a Keenetic does not do that to a client without a session; if this is one, "
            "it trusts this address and no password is needed",
            how="`router status` may already work; nothing was stored because no password "
            "can be verified here",
        )

    def preflight(self) -> str | None:
        found = self._challenge()
        return (
            f"{self.vendor} {found.shown}: challenge-response login; router-cli sends one "
            "login and never retries, because the router blocks an address after repeated "
            "failures"
        )

    def login(self, user: str, password: str) -> None:
        jar = self._jar()
        if jar is not None:
            jar.clear()
        found = self._challenge()
        request = HttpRequest(
            "POST",
            AUTH,
            kind="login",
            json_body={"login": user, "password": challenge_key(user, password, found)},
            secret_fields=frozenset({"password"}),
        )
        try:
            self.transport.send(request)
        except HttpStatusError as exc:
            if exc.status != 401:
                raise NotLoggedInError(
                    what=f"the Keenetic answered the login with HTTP {exc.status}",
                    why=exc.why,
                    how="the router may be blocking this address after failed logins; wait a "
                    "few minutes",
                ) from exc
            hint = (
                "; this firmware also offers the ndw4 login (5.2+), which some builds require "
                "- the password may be right and the scheme unsupported"
                if found.ndw4_offered
                else ""
            )
            raise NotLoggedInError(
                what="the Keenetic rejected the login",
                why=f"wrong user or password{hint}",
                how="check them; the user needs the 'Web interface' permission",
            ) from exc
        self._verify_session()
        self._logged_in = True
        self._last_ok = self._clock()

    def _verify_session(self) -> None:
        """A 200 to the login POST is not proof (a proxy in front may answer anything): the
        session must read the router's own JSON."""
        try:
            self.transport.get(AUTH)  # a session answers 200 here; a 401 is the challenge again
            text = self.transport.get("/rci/show/version")
            data = parse(text)
        except (HttpStatusError, ValueError) as exc:
            raise NotLoggedInError(
                what="the Keenetic did not open a session",
                why="the login was answered, but the RCI API still refuses or does not answer "
                "with JSON",
                how="check the user's 'Web interface' permission and the address; nothing "
                "was stored",
            ) from exc
        if (
            not isinstance(data, dict)
            or rci_error(text)
            or not any(data.get(k) for k in ("model", "title", "release", "hw_id"))
        ):
            raise NotLoggedInError(
                what="the Keenetic did not open a session",
                why="/rci/show/version did not answer with the router's version record",
                how="check the address (a proxy in front of the router?); nothing was stored",
            )

    def session_active(self) -> bool:
        return self._logged_in

    def _relogin(self) -> None:
        """Log in with the stored credentials. A refused login is remembered: the same command
        never sends a second attempt (the router blocks an address after repeated failures)."""
        if self._refused is not None:
            raise self._refused
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no Keenetic credentials stored",
                why="the RCI API answers 401 without a session",
                how="run `router login --driver keenetic --host <router>`",
            )
        try:
            self.login(*creds)
        except RouterCliError as exc:
            # a POST whose answer was lost may have been counted by the router: spent either way
            self._refused = exc
            raise

    def _get(self, path: str) -> Any:
        """A read of ``path`` as JSON, logging in on first use and once more if the session
        (300 s idle) ran out."""
        text = self._read(path)
        self._last_ok = self._clock()
        message = rci_error(text)
        if message:
            raise RouterError(what=f"the Keenetic failed {path}", why=_text(message) or "", how="")
        try:
            return parse(text) if text.strip() else None
        except ValueError as exc:
            raise RouterError(
                what=f"the answer of {path} is not JSON",
                why=_text(text[:120]) or "an empty answer",
                how="is this really a Keenetic? try `router detect`",
            ) from exc

    def _read(self, path: str) -> str:
        for attempt in range(2):
            try:
                return self.transport.get(path)
            except HttpStatusError as exc:
                if exc.status != 401:
                    raise
                self._explain_401(path, attempt, exc)
                self._relogin()
        raise internal("unreachable")  # pragma: no cover

    def _explain_401(self, path: str, attempt: int, exc: HttpStatusError) -> None:
        """Raise when a 401 is not an expired session; return when logging in again is right."""
        fresh = self._logged_in and self._clock() - self._last_ok < SESSION_FRESH_S
        if fresh and self._session_alive():
            # a session that answered moments ago and still answers /auth did not expire (nor
            # did the router restart): this path is denied
            raise RouterError(
                what=f"the Keenetic refuses this account {path}",
                why="a 401 right after a good answer is a permission, not a session",
                how="check the user's permissions in the router's Management > Users",
            ) from exc
        if attempt:
            raise NotLoggedInError(
                what="the Keenetic refuses the session it just opened",
                why="the account may lack the 'Web interface' permission",
                how="check the user in the router's Management > Users page",
            ) from exc

    def _session_alive(self) -> bool:
        try:
            self.transport.get(AUTH)
        except HttpStatusError:
            return False
        return True

    def _optional(self, path: str) -> Any:
        """A read of a path that a router may not have (no mesh component, no permission)."""
        try:
            return self._get(path)
        except NotLoggedInError:
            raise
        except RouterCliError:
            if self._refused is not None:
                raise  # the failure was the login's, not the path's
            return None

    # ── reads ────────────────────────────────────────────────────────────────
    def _interfaces(self) -> dict[str, dict[str, Any]]:
        data = self._optional("/rci/show/interface")
        if not isinstance(data, dict):
            return {}
        return {k: v for k, v in data.items() if isinstance(v, dict)}

    @staticmethod
    def _macs(interfaces: dict[str, dict[str, Any]]) -> list[str]:
        """Every MAC the router reports for itself, the LAN bridge first: the router's
        identity for the layer that tells routers apart across IP changes."""

        def order(item: tuple[str, dict[str, Any]]) -> tuple[int, str]:
            name, iface = item
            kind = str(iface.get("type", ""))
            rank = 0 if name == "Bridge0" else 1 if kind == "Bridge" else 2
            return rank, name

        out: list[str] = []
        for _, iface in sorted(interfaces.items(), key=order):
            mac = _mac(iface.get("mac"))
            if mac and mac not in out:
                out.append(mac)
        return out

    def _build_info(self, version: Any, interfaces: dict[str, dict[str, Any]]) -> RouterInfo:
        data = version if isinstance(version, dict) else {}
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=_text(data.get("model") or data.get("device")) or "",
            vendor=_text(data.get("vendor") or data.get("manufacturer")) or self.vendor,
            firmware=_text(data.get("title") or data.get("release")) or "",
            hardware=_text(data.get("hw_id")) or "",
            serial=_text(data.get("serial")) or "",
            macs=self._macs(interfaces),
        )

    def info(self) -> RouterInfo:
        return self._build_info(self._get("/rci/show/version"), self._interfaces())

    @staticmethod
    def _uptime(system: Any) -> int | None:
        value = _int(system.get("uptime")) if isinstance(system, dict) else None
        return value if value is not None and 0 <= value < MAX_UPTIME_S else None

    def uptime_s(self) -> int | None:
        return self._uptime(self._get("/rci/show/system"))

    @staticmethod
    def _wan(interfaces: dict[str, dict[str, Any]]) -> WanInfo | None:
        for iface in interfaces.values():
            if _truthy(iface.get("defaultgw")) and _ip(iface.get("address")):
                return WanInfo(
                    ipv4=_ip(iface.get("address")),
                    netmask=_ip(iface.get("mask")),
                    gateway=_ip(iface.get("gateway")),
                    mac=_mac(iface.get("mac")),
                )
        return None

    def radios(self, interfaces: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """The Wi-Fi radios (``WifiMaster*``): name, MAC, channel, band."""
        out = []
        for name, iface in sorted(
            (self._interfaces() if interfaces is None else interfaces).items()
        ):
            if iface.get("type") != "WifiMaster":
                continue
            channel = _int(iface.get("channel"))
            out.append(
                {
                    "name": name,
                    "mac": _mac(iface.get("mac")),
                    "channel": channel,
                    "band": _band(channel),
                }
            )
        return out

    def mesh_members(self) -> list[MeshMember]:
        """The Wi-Fi System members (empty when the router has no mesh component)."""
        out = []
        for row in rows(self._optional("/rci/show/mws/member"), "member"):
            mac = _mac(row.get("mac"))
            if mac is None:
                continue
            out.append(
                MeshMember(
                    mac=mac,
                    ip=_ip(row.get("ip")),
                    name=_text(row.get("known-host") or row.get("hostname") or row.get("name")),
                    model=_text(row.get("model")),
                    firmware=_text(row.get("fw")),
                    mode=_text(row.get("mode")),
                    cid=_text(row.get("cid")),
                )
            )
        return out

    def status(self) -> Status:
        interfaces = self._interfaces()
        info = self._build_info(self._get("/rci/show/version"), interfaces)
        system = self._get("/rci/show/system")
        uptime = self._uptime(system)
        bridge = interfaces.get("Bridge0", {})
        extra: dict[str, Any] = {
            "hostname": system.get("hostname") if isinstance(system, dict) else None,
            "cpuload": system.get("cpuload") if isinstance(system, dict) else None,
            "wifi_radios": self.radios(interfaces),
            "mesh_members": [asdict(m) for m in self.mesh_members()],
        }
        return Status(
            router=info,
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            wan=self._wan(interfaces),
            lan_ip=_ip(bridge.get("address")),
            extra=extra,
        )

    def _band_lookup(self) -> Callable[[str | None], str | None]:
        """AP name -> band of its radio, from the channel the radio reports."""
        band_of_radio = {
            name: _band(_int(iface.get("channel")))
            for name, iface in self._interfaces().items()
            if iface.get("type") == "WifiMaster"
        }
        return lambda ap: band_of_radio.get(ap.split("/")[0]) if ap else None

    @staticmethod
    def _host_device(row: dict[str, Any], band: Callable[[str | None], str | None]) -> Device:
        mws = row.get("mws") if isinstance(row.get("mws"), dict) else {}
        ap = _text(row.get("ap"))
        link = mws or row
        rate = _int(link.get("txrate"))
        return Device(
            mac=_mac(row.get("mac")) or "",
            ip=_ip(row.get("ip")),
            hostname=_text(row.get("name")) or _text(row.get("hostname")),
            interface="wifi" if (ap or row.get("ssid") or mws) else "lan",
            band=band(ap),  # a mesh client's AP belongs to the satellite: its radio is unknown
            rssi_dbm=_int(link.get("rssi")),
            speed_kbps=rate * 1000 if rate is not None else None,
            mode=_text(link.get("mode")),
            connected_s=_int(link.get("uptime")),
        )

    @staticmethod
    def _overlay_station(device: Device, sta: dict[str, Any], ap_band: str | None) -> None:
        """What the live association says wins over the hotspot snapshot, where it says it."""
        rate = _int(sta.get("txrate"))
        device.interface, device.online = "wifi", True
        device.band = ap_band or device.band
        device.rssi_dbm = _first(_int(sta.get("rssi")), device.rssi_dbm)
        device.mode = _text(sta.get("mode")) or device.mode
        device.connected_s = _first(_int(sta.get("uptime")), device.connected_s)
        if rate is not None:
            device.speed_kbps = rate * 1000

    def devices(self) -> list[Device]:
        band = self._band_lookup()
        by_mac: dict[str, Device] = {}
        for row in records(self._get("/rci/show/ip/hotspot"), "host", "host list"):
            mac = _mac(row.get("mac"))
            # Registered-but-offline hosts are not "connected now" (the inventory stamps every
            # polled device as seen), and a host has one row per interface.
            if mac and mac not in by_mac and _truthy(row.get("active")):
                by_mac[mac] = self._host_device(row, band)
        for sta in rows(self._optional("/rci/show/associations"), "station"):
            mac = _mac(sta.get("mac"))
            if mac:
                device = by_mac.setdefault(mac, Device(mac=mac))
                self._overlay_station(device, sta, band(_text(sta.get("ap"))))
        return list(by_mac.values())

    def _bindings(self) -> list[dict[str, Any]]:
        return records(self._get("/rci/show/ip/dhcp/bindings"), "lease", "lease table")

    def _static(self) -> list[tuple[str, str]]:
        """(mac, ip) of every configured ``ip dhcp host``. A read that fails is an error, never
        an empty table (a plan or an inventory poll would act on "no bindings"); only a 404,
        the path of a router with none configured [INFERENCE], is empty."""
        try:
            data = self._get("/rci/ip/dhcp/host")
        except HttpStatusError as exc:
            if exc.status != 404:
                raise
            data = []
        out = []
        for row in records(data, "host", "static binding table"):
            mac, ip = _mac(row.get("mac")), _ip(row.get("ip"))
            if not (mac and ip):
                raise RouterError(
                    what="a static binding of the Keenetic has no readable MAC and address",
                    why=_text(json.dumps(row)[:120]) or "",
                    how="nothing was changed; the binding table is in a shape this driver does "
                    "not know",
                )
            out.append((mac, ip))
        return out

    def _names(self, strict: bool = False) -> dict[str, str]:
        names: dict[str, str] = {}
        data = (
            self._get("/rci/show/ip/hotspot") if strict else self._optional("/rci/show/ip/hotspot")
        )
        for row in rows(data, "host"):
            mac, name = _mac(row.get("mac")), _text(row.get("name"))
            if mac and name:
                names.setdefault(mac, name)
        return names

    def leases(self) -> list[Lease]:
        static = set(self._static())
        out: list[Lease] = []
        seen: set[tuple[str, str]] = set()
        for row in self._bindings():
            mac, ip = _mac(row.get("mac")), _ip(row.get("ip"))
            if mac is None or ip is None:
                continue
            seen.add((mac, ip))
            # by (MAC, address): a client still on its old dynamic lease is not "reserved"
            reserved = (mac, ip) in static or _is_reservation(row)
            out.append(
                Lease(
                    mac=mac,
                    ip=ip,
                    hostname=_text(row.get("hostname")) or _text(row.get("name")),
                    kind="reservation" if reserved else "dynamic",
                    expires=None if reserved else _expiry(row.get("expires")),
                )
            )
        names = self._names()
        for mac, ip in sorted(static):
            if (mac, ip) not in seen:
                out.append(
                    Lease(mac=mac, ip=ip, hostname=names.get(mac), kind="reservation", active=False)
                )
        return out

    def reservations(self) -> list[Reservation]:
        names = self._names()
        return [Reservation(mac=mac, ip=ip, name=names.get(mac)) for mac, ip in self._static()]

    # ── write plans ──────────────────────────────────────────────────────────
    def _write(
        self,
        commands: list[dict[str, Any]],
        note: str,
        mac: str,
        ip: str | None,
        name: str | None = None,
    ) -> list[Step]:
        """The commands, a check of the answer, a read-back of the binding (a Keenetic can
        answer 200 to a change that did nothing, and a half-applied change must not be saved),
        then ``system configuration save`` (a change is otherwise lost at the next reboot) and
        a check that the save was acknowledged."""
        return [
            HttpRequest("POST", RCI, kind="write", json_body=commands, note=note),
            Deferred("check the router's answer for an error status", _check_answer),
            Deferred(
                "read the binding back before saving",
                lambda _transport, _previous: self._read_back(mac, ip, name),
            ),
            HttpRequest(
                "POST", RCI, kind="write", json_body=[SAVE], note="system configuration save"
            ),
            Deferred("check that the router acknowledged the save", _check_save),
        ]

    def _read_back(self, mac: str, ip: str | None, name: str | None) -> list[HttpRequest]:
        try:
            return self._expect_binding(mac, ip, name)
        except RouterCliError as exc:
            if "NOT saved" in exc.how:
                raise
            raise RouterError(
                what="the change was sent but could not be confirmed",
                why=exc.why or exc.what,
                how="it may be live but NOT saved (a reboot undoes it): check `router leases "
                "--reserved`, then fix it on the router or save it with `system configuration "
                "save`",
            ) from exc

    def _expect_binding(self, mac: str, ip: str | None, name: str | None) -> list[HttpRequest]:
        found = dict(self._static()).get(mac)
        named = self._names(strict=True).get(mac) if name else None
        if found != ip or (name and named != name):
            raise RouterError(
                what="the Keenetic accepted the change but it is not as requested",
                why=f"{mac} is bound to {found or 'nothing'} (expected {ip or 'nothing'})"
                + (f", named {named or 'nothing'} (expected {name})" if name else ""),
                how="the part the router accepted is live but NOT saved (a reboot undoes it): "
                "check `router leases --reserved`, then fix it on the router or save it with "
                "`system configuration save`",
            )
        return []

    _SHAPE_NOTE = (
        "request shape: the documented `ip dhcp host` / `known host` CLI commands as RCI JSON "
        "(not seen in a capture from a real router)"
    )

    def plan_reserve(self, mac: str, ip: str, name: str | None) -> WritePlan:
        mac, ip = normalize_mac(mac), validate_ipv4(ip)
        label = _text(name)
        commands: list[dict[str, Any]] = []
        if label:
            commands.append({"known": {"host": {"mac": mac, "name": label}}})
        commands.append({"ip": {"dhcp": {"host": {"mac": mac, "ip": ip}}}})
        static = dict(self._static())
        for other_mac, other_ip in static.items():
            if other_ip == ip and other_mac != mac:
                raise UsageError(
                    what=f"{ip} is already reserved for {other_mac}",
                    why="a Keenetic binds one address to one MAC",
                    how="unreserve it first",
                )
        # Even an existing binding is sent again: the settings are idempotent, and the save that
        # follows makes a binding a failed earlier save left only in the running config last.
        again = static.get(mac) == ip
        return WritePlan(
            summary=(
                f"re-apply and save the reservation of {ip} for {mac}"
                if again
                else f"reserve {ip} for {mac}"
            )
            + (f" ({label})" if label else ""),
            steps=self._write(commands, f"ip dhcp host {mac} {ip}", mac, ip, label),
            verified=False,
            notes=[self._SHAPE_NOTE, "saved with `system configuration save`"],
        )

    def plan_unreserve(self, mac: str) -> WritePlan:
        mac = normalize_mac(mac)
        static = dict(self._static())
        if mac not in static:
            raise MissingTargetError(
                what=f"{mac} has no static lease", why="", how="`router leases`"
            )
        return WritePlan(
            summary=f"remove the reservation of {mac} ({static[mac]})",
            steps=self._write(
                [{"ip": {"dhcp": {"host": {"mac": mac, "no": True}}}}],
                f"no ip dhcp host {mac}",
                mac,
                None,
            ),
            verified=False,
            notes=[
                self._SHAPE_NOTE,
                "the device stays registered (`known host`); only its fixed address goes",
            ],
        )


__all__ = ["Challenge", "Keenetic", "MeshMember", "challenge_key", "rci_error", "read_challenge"]
