"""fritzbox — AVM FRITZ!Box (and other FRITZ!OS devices) through TR-064, the SOAP management
interface FRITZ! documents publicly. Read-only.

WHAT IS VERIFIED, AND WHAT IS NOT
    Written from FRITZ!'s own TR-064 documents (``TR-064_First_Steps.pdf`` with its content
    level authentication example, the per-service ``Hosts``, ``DeviceInfo``,
    ``WLANConfiguration``, ``LANHostConfigManagement`` and ``WANIPConnection`` documents on
    fritz.support) and the shape of ``/jason_boxinfo.xml`` that public write-ups show. The
    digest arithmetic is checked against the worked example in the First Steps document. NO
    FRITZ!Box was available: every request/response shape is exercised against fixtures only
    (``tests/fixtures/fritzbox``), so a test that passes proves the parser, not the firmware.

WHERE EACH THING IS
    * ``GET /jason_boxinfo.xml`` on the web port (80): no login. ``<j:Name>`` is the model,
      ``<j:Version>`` the firmware, ``<j:HW>`` the hardware id. ``<j:Serial>`` is, in fact,
      the box's LAN MAC address (12 hex digits): it is reported as a MAC, never as a serial.
      This is the whole GET-only ``probe``.
    * TR-064 itself is on a different port: 49000 (HTTP) or 49443 (TLS). ``Transport`` has no
      port argument, so the driver puts ``:49000`` in front of the path (``base_url + path``).
      A host given with an explicit port is used as given. ``GET :49000/tr64desc.xml`` is the
      public device description: the control URL of each service (kept; the documented
      default URLs are the fallback only for a description that lists no services) and
      ``serialNumber`` (documented as the device MAC).
    * Actions are SOAP POSTs (``SoapRequest``) to those control URLs with a ``SOAPACTION``
      header. Used: DeviceInfo ``GetInfo``; Hosts ``GetHostNumberOfEntries`` and
      ``GetGenericHostEntry``; WLANConfiguration:N ``GetInfo`` / ``GetTotalAssociations`` /
      ``GetGenericAssociatedDeviceInfo``; LANHostConfigManagement ``GetInfo``;
      WANIPConnection / WANPPPConnection ``GetInfo``. Wi-Fi passwords (``GetSecurityKeys``)
      are never asked for.

CONTENT LEVEL AUTHENTICATION (First Steps, chapter 4.1.2 / 10.7)
    The documented alternative to HTTP digest, used here because it needs nothing from the
    transport but a body: a request carries ``<h:InitChallenge><UserID>`` and the answer
    carries ``<h:Challenge>`` with a ``Nonce`` and the ``Realm`` ``F!Box SOAP-Auth``. The
    next request carries ``<h:ClientAuth>`` with ``Auth = md5(secret ":" nonce)`` and
    ``secret = md5(user ":" realm ":" password)`` (both hex); an authenticated answer carries
    ``<h:NextChallenge>`` with the nonce for the request after it, so the nonce is chained
    and a driver instance is sequential. There is no server session to close
    (``end_session`` sends nothing).
    A wrong password is ONE rejected ``ClientAuth``: the box rate-limits failed logins, so a
    fresh nonce that is rejected ends the attempt, and every later call of that driver
    instance raises the same error without sending anything. A cached nonce the box no longer
    knows (it forgot it) is the one case that is retried, once, with the fresh nonce.

WHAT IT CANNOT DO
    * No write plans. The content level authentication nonce is chained through every reply,
      so a request cannot be rendered for ``--dry-run`` before it is sent; and FRITZ! publishes
      no action that binds a MAC to an address (``LANHostConfigManagement`` has only the
      DHCP pool, the router address and an IP-only ``ReservedAddresses`` list), so there is
      no documented static-lease write to plan.
    * The mesh topology (``X_AVM-DE_GetMeshListPath``) is a separate document and is not read.
    * UPnP answers a SOAP fault with HTTP 500. ``HttpTransport`` raises on every HTTP error,
      so ``_post`` asks for the error body (``keep_error_body``) and parses a 500's SOAP
      document like a 200's: a fault is a ``Tr064Fault``, a challenge is answered. A 500 whose
      body is not SOAP, and any other error status, surfaces as "<action> failed".
    * A FRITZ!Repeater / Powerline unit is detected too (it answers boxinfo); it is labelled by
      its model, and the router-only reads (WAN, router address, DHCP leases, the ``lan`` and
      ``dhcp`` areas) are skipped for it instead of sending requests to services it does not list.
    * TR-064 is off by default: "Allow access for applications" must be on in the box's
      home-network settings, and the user needs the box-settings right.
"""

from __future__ import annotations

import hashlib
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

from .._errors import (
    NetworkError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    unsupported,
)
from ..http import HttpRequest, HttpStatusError, Transport
from ..models import (
    Device,
    Lease,
    RouterInfo,
    Status,
    WanInfo,
    format_uptime,
    is_mac,
    normalize_mac,
)
from .base import BaseDriver, Capability, CredentialSource, SettingSpec

BOXINFO = "/jason_boxinfo.xml"
DESCRIPTION = "/tr64desc.xml"
TR064_PORT = 49000
TR064_TLS_PORT = 49443

SERVICE_PREFIX = "urn:dslforum-org:service:"
DEVICE_PREFIX = "urn:dslforum-org:device:"
SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP_ENCODING = "http://schemas.xmlsoap.org/soap/encoding/"
AUTH_NS = "http://soap-authentication.org/digest/2001/10/"
JASON_NS = "avm.de"

DEVICE_INFO = "DeviceInfo:1"
HOSTS = "Hosts:1"
LAN_HOST = "LANHostConfigManagement:1"
WAN_IP = "WANIPConnection:1"
WAN_PPP = "WANPPPConnection:1"

# The control URLs of FRITZ!'s own examples and service list; used only when ``tr64desc.xml``
# lists no services.
DEFAULT_CONTROL = {
    DEVICE_INFO: "/upnp/control/deviceinfo",
    HOSTS: "/upnp/control/hosts",
    LAN_HOST: "/upnp/control/lanhostconfigmgm",
    WAN_IP: "/upnp/control/wanipconnection1",
    WAN_PPP: "/upnp/control/wanpppconn1",
    "WLANConfiguration:1": "/upnp/control/wlanconfig1",
    "WLANConfiguration:2": "/upnp/control/wlanconfig2",
    "WLANConfiguration:3": "/upnp/control/wlanconfig3",
}

ACTION_NOT_AUTHORIZED = 606
BANDS = {"2400": "2.4GHz", "5000": "5GHz", "6000": "6GHz"}
AREA_BANDS = {"wifi-2g": "2.4GHz", "wifi-5g": "5GHz", "wifi-6g": "6GHz"}
_WLAN_SERVICE = re.compile(r"^WLANConfiguration:(\d+)$")
_AUTH_ELEMENT = re.compile(r"(<Auth>)[^<]*(</Auth>)")
_HEX_MAC = re.compile(r"^[0-9A-Fa-f]{12}$")

TR064_OFF_HINT = (
    "TR-064 is off on a FRITZ!Box until 'Allow access for applications' is switched on in its "
    "home-network settings (and the user needs the box-settings right)"
)


# ── XML ──────────────────────────────────────────────────────────────────────
def parse_xml(text: str, what: str) -> ET.Element:
    """Parse a document the box sent. A DTD is refused: nothing the box says needs one, and
    entity expansion is how a hostile answer would hurt."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise RouterError(
            what=f"the FRITZ!Box {what} carries a DTD",
            why="TR-064 documents never do; refusing to expand entities",
            how="is this really a FRITZ!Box? try `router detect`",
        )
    try:
        return ET.fromstring(text.strip())
    except ET.ParseError as exc:
        raise RouterError(
            what=f"the FRITZ!Box {what} is not XML",
            why=str(exc),
            how="is this really a FRITZ!Box? try `router detect`",
        ) from exc


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def child_values(element: ET.Element) -> dict[str, str]:
    return {local(child.tag): (child.text or "").strip() for child in element}


def _mac_of(value: str) -> str | None:
    """A MAC from a boxinfo serial / description serial (12 hex digits) or a colon MAC."""
    value = value.strip()
    if _HEX_MAC.match(value) or is_mac(value):
        return normalize_mac(value)
    return None


# ── public documents ─────────────────────────────────────────────────────────
@dataclass(frozen=True)
class BoxInfo:
    """``/jason_boxinfo.xml``: unauthenticated, on the web port."""

    name: str
    hardware: str
    version: str
    mac: str | None  # the file calls it Serial; it is the LAN MAC


def unit_kind(model: str) -> str:
    """ "router", or "repeater" / "powerline" for the FRITZ! units that answer boxinfo and the
    device description but have no WAN side or routing to read."""
    lowered = model.lower()
    if "repeater" in lowered:
        return "repeater"
    return "powerline" if "powerline" in lowered else "router"


def parse_boxinfo(text: str) -> BoxInfo | None:
    """None when the text is not a FRITZ!OS box-info document (any other host's answer)."""
    try:
        root = parse_xml(text, "box info")
    except RouterError:
        return None
    namespace = root.tag.partition("}")[0] if root.tag.startswith("{") else ""
    if local(root.tag) != "BoxInfo" or JASON_NS not in namespace:
        return None
    values = child_values(root)
    if not values.get("Name"):
        return None
    return BoxInfo(
        name=values["Name"],
        hardware=values.get("HW", ""),
        version=values.get("Version", ""),
        mac=_mac_of(values.get("Serial", "")),
    )


@dataclass(frozen=True)
class Description:
    """``/tr64desc.xml`` (TR-064 port): the model, the device MAC and each service's control URL."""

    model: str
    mac: str | None
    services: dict[str, str]  # "Hosts:1" -> "/upnp/control/hosts"


def _control_path(control: str) -> str | None:
    """The path (and query) a control URL names on the box's own host. The driver always sends
    to its own origin, so only the path of an absolute URL matters; a relative one is relative to
    the root. None for an empty or malformed one."""
    if not control:
        return None
    try:
        parts = urlsplit(control)
    except ValueError:
        return None
    path = parts.path if parts.scheme or control.startswith("//") else control.split("?")[0]
    if not path:
        return None
    path = "/" + path.lstrip("/")
    query = parts.query
    return f"{path}?{query}" if query else path


def parse_description(text: str) -> Description:
    """The device description, or a RouterError when the document is not one: any well-formed
    XML a web server answers at that path would otherwise read as "TR-064 answers"."""
    root = parse_xml(text, "device description")
    model = mac = ""
    services: dict[str, str] = {}
    first_device = next((e for e in root.iter() if local(e.tag) == "device"), None)
    device_type = (
        child_values(first_device).get("deviceType", "") if first_device is not None else ""
    )
    if local(root.tag) != "root" or not device_type.startswith(DEVICE_PREFIX):
        raise RouterError(
            what="the FRITZ!Box device description is not a TR-064 device description",
            why=f"root element {local(root.tag)!r}, first deviceType {device_type[:60]!r} "
            f"(expected <root> and {DEVICE_PREFIX}...)",
            how="is this really a FRITZ!Box with TR-064 on? try `router detect`",
        )
    if first_device is not None:
        top = child_values(first_device)
        model = top.get("modelName", "")
        mac = top.get("serialNumber", "")
    for element in root.iter():
        if local(element.tag) != "service":
            continue
        values = child_values(element)
        kind, control = values.get("serviceType", ""), values.get("controlURL", "")
        if kind.startswith(SERVICE_PREFIX) and (path := _control_path(control)):
            services[kind[len(SERVICE_PREFIX) :]] = path
    return Description(model=model, mac=_mac_of(mac), services=services)


# ── SOAP ─────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class SoapRequest(HttpRequest):
    """A SOAP POST: ``HttpRequest`` carries form or JSON bodies only, and this body is the
    XML envelope. The digest in ``<Auth>`` is replayable for one request, so it is masked in
    ``--dry-run`` style output unless secrets are asked for."""

    envelope: str = ""

    @property
    def content_type(self) -> str:
        return 'text/xml; charset="utf-8"'

    def body(self) -> bytes:
        return self.envelope.encode("utf-8")

    def shown_body(self, show_secrets: bool) -> str:
        if show_secrets:
            return self.envelope
        return _AUTH_ELEMENT.sub(r"\1<redacted>\2", self.envelope)


def digest(user: str, realm: str, password: str, nonce: str) -> str:
    """``md5(secret ":" nonce)`` with ``secret = md5(user ":" realm ":" password)``, both as
    lowercase hex — First Steps, "Content Level Authentication"."""
    secret = hashlib.md5(f"{user}:{realm}:{password}".encode(), usedforsecurity=False).hexdigest()
    return hashlib.md5(f"{secret}:{nonce}".encode(), usedforsecurity=False).hexdigest()


def envelope(
    service_type: str, action: str, args: Sequence[tuple[str, str]], header: str = ""
) -> str:
    arguments = "".join(f"<{name}>{escape(value)}</{name}>" for name, value in args)
    head = f"<s:Header>{header}</s:Header>" if header else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_NS}" s:encodingStyle="{SOAP_ENCODING}">{head}'
        f'<s:Body><u:{action} xmlns:u="{service_type}">{arguments}</u:{action}></s:Body>'
        "</s:Envelope>"
    )


@dataclass(frozen=True)
class Challenge:
    status: str  # "Unauthenticated" (Challenge) | "Authenticated" (NextChallenge)
    nonce: str
    realm: str


@dataclass(frozen=True)
class Reply:
    values: dict[str, str] | None
    challenge: Challenge | None
    fault: tuple[int, str] | None


def _challenge_of(header: ET.Element) -> Challenge | None:
    for item in header:
        if local(item.tag) in ("Challenge", "NextChallenge"):
            got = child_values(item)
            return Challenge(got.get("Status", ""), got.get("Nonce", ""), got.get("Realm", ""))
    return None


def _fault_of(fault: ET.Element) -> tuple[int, str]:
    got = {local(e.tag): (e.text or "").strip() for e in fault.iter() if len(e) == 0}
    code = got.get("errorCode", "")
    return (int(code) if code.isascii() and code.isdigit() else 0, got.get("errorDescription", ""))


def parse_reply(text: str) -> Reply:
    root = parse_xml(text, "SOAP answer")
    parts = {local(part.tag): part for part in root}
    header, body = parts.get("Header"), parts.get("Body")
    challenge = _challenge_of(header) if header is not None else None
    first = next(iter(body), None) if body is not None else None
    if first is None:
        return Reply(values=None, challenge=challenge, fault=None)
    if local(first.tag) == "Fault":
        return Reply(values=None, challenge=challenge, fault=_fault_of(first))
    return Reply(values=child_values(first), challenge=challenge, fault=None)


def _fault_reply(exc: HttpStatusError) -> Reply | None:
    """The SOAP fault or login challenge an HTTP 500 carries (UPnP sends a fault that way), or
    None when the error is another status or its body is anything else: an error page that
    happens to be well-formed XML is not an answer."""
    if exc.status != 500 or not exc.body:
        return None
    try:
        reply = parse_reply(exc.body)
    except RouterError:
        return None
    return reply if reply.fault or reply.challenge else None


class Tr064Fault(RouterError):
    """A UPnP error the box answered an action with (``errorCode``)."""

    def __init__(self, what: str, code: int, why: str = "", how: str = "") -> None:
        super().__init__(what, why, how)
        self.code = code


# ── model ────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Host:
    """One ``GetGenericHostEntry``."""

    mac: str
    ip: str | None
    name: str | None
    source: str
    interface: str
    active: bool
    lease_s: int | None


@dataclass(frozen=True)
class Radio:
    """One WLANConfiguration service: a radio, or the guest network of one."""

    number: int
    enabled: bool
    ssid: str
    channel: int
    band: str | None
    standard: str
    bssid: str | None
    guest: bool


def _flag(value: str) -> bool:
    return value.strip().lower() in ("1", "true")


def _int(value: str) -> int | None:
    return int(value) if value.strip().isdigit() else None


def _band_of(info: dict[str, str]) -> str | None:
    """The radio's band: the documented ``X_AVM-DE_FrequencyBand``, else the channel number
    (2.4 GHz channels are 1..14, 5 GHz ones 36 and up; 0 = automatic says nothing)."""
    band = BANDS.get(info.get("NewX_AVM-DE_FrequencyBand", ""))
    if band:
        return band
    channel = _int(info.get("NewChannel", "")) or 0
    if 1 <= channel <= 14:
        return "2.4GHz"
    return "5GHz" if channel >= 36 else None


def _expiry(seconds: int | None) -> str | None:
    if seconds is None or seconds <= 0:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + seconds))


def _list(value: str) -> list[str]:
    return [item for item in re.split(r"[,\s]+", value) if item]


class FritzBox(BaseDriver):
    name: ClassVar[str] = "fritzbox"
    title: ClassVar[str] = "AVM FRITZ!Box (TR-064 SOAP, read-only)"
    vendor: ClassVar[str] = "AVM"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.SETTINGS,
            Capability.LOGIN,
        }
    )
    areas: ClassVar[dict[str, str]] = {
        "lan": "the box's own address and netmask (read-only)",
        "dhcp": "DHCP server: on/off, pool, DNS, reserved addresses (read-only)",
        "wifi-2g": "the 2.4 GHz radio and its networks (read-only)",
        "wifi-5g": "the 5 GHz radio and its networks (read-only)",
        "wifi-6g": "the 6 GHz radio and its networks (read-only)",
    }
    notes: ClassVar[list[str]] = [
        "needs TR-064 switched on in the box ('Allow access for applications') and stored "
        "credentials (`router login --driver fritzbox`): the box's own user name is not 'admin'",
        "reads: /jason_boxinfo.xml (no login, also the probe) and SOAP actions on port 49000 "
        "with content level authentication; no writes (no documented static-lease action)",
        "verified against fixtures only; no FRITZ!Box was available while writing it",
    ]

    def __init__(self, transport: Transport, credentials: CredentialSource | None = None) -> None:
        super().__init__(transport, credentials)
        self._login: tuple[str, str] | None = None
        self._nonce: str | None = None
        self._realm = "F!Box SOAP-Auth"
        self._denied: NotLoggedInError | None = None
        self._boxinfo_read = False
        self._boxinfo_cache: BoxInfo | None = None
        self._description_cache: Description | None = None
        self._radios_cache: list[Radio] | None = None
        self._kind_cache: str | None = None
        self._web_port_error: NetworkError | None = None

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        try:
            box = parse_boxinfo(transport.get(BOXINFO))
        except NetworkError:
            raise
        except RouterCliError:
            return None
        return box.name if box else None

    def preflight(self) -> str | None:
        """One GET of the public device description on the TR-064 port, so a password is not
        typed for a box whose TR-064 is off."""
        description = self._description()
        if description.services and DEVICE_INFO not in description.services:
            raise RouterError(
                what=f"{self.bare_host}'s TR-064 description does not list DeviceInfo",
                why="every TR-064 login starts with a DeviceInfo request",
                how="is this really a FRITZ!Box with TR-064 on? try `router detect`",
            )
        model = description.model
        note = f"TR-064 answers ({model})" if model else "TR-064 answers"
        kind = unit_kind(model)
        return note if kind == "router" else f"{note}: a {kind} unit, no WAN or routing to read"

    # ── transport plumbing ───────────────────────────────────────────────────
    def _prefix(self) -> str:
        """``:49000`` (``:49443`` over TLS) unless the host was given with a port."""
        parts = urlsplit(self.transport.base_url)
        if parts.port is not None:
            return ""
        return f":{TR064_TLS_PORT if parts.scheme == 'https' else TR064_PORT}"

    def _description(self) -> Description:
        if self._description_cache is None:
            try:
                text = self.transport.get(self._prefix() + DESCRIPTION)
            except NetworkError as exc:
                if self._web_port_error is not None:
                    raise self._web_port_error from exc  # the whole host is down, not TR-064 off
                raise NetworkError(
                    what=f"TR-064 on {self.bare_host} did not answer",
                    why=exc.why or exc.what,
                    how=TR064_OFF_HINT,
                ) from exc
            except RouterError as exc:
                raise RouterError(
                    what=f"{self.bare_host} has no TR-064 device description",
                    why=exc.what,
                    how=TR064_OFF_HINT,
                ) from exc
            self._description_cache = parse_description(text)
        return self._description_cache

    def _control(self, service: str) -> str:
        listed = self._description().services
        # a box that lists its services is trusted about them: a request for one it does not
        # list is a guess at a URL that is not there (a repeater has no WAN or DHCP service)
        found = listed.get(service) if listed else DEFAULT_CONTROL.get(service)
        if found is None:
            raise unsupported(self.name, f"the {service} service (this box does not list it)")
        return found

    def _creds(self) -> tuple[str, str] | None:
        if self._login is not None:
            return self._login
        return self.credentials() if self.credentials else None

    def _header(self, creds: tuple[str, str] | None) -> str:
        if creds is None:
            return ""
        user = escape(creds[0])
        if self._nonce is None:
            return (
                f'<h:InitChallenge xmlns:h="{AUTH_NS}" s:mustUnderstand="1">'
                f"<UserID>{user}</UserID></h:InitChallenge>"
            )
        auth = digest(creds[0], self._realm, creds[1], self._nonce)
        return (
            f'<h:ClientAuth xmlns:h="{AUTH_NS}" s:mustUnderstand="1">'
            f"<Nonce>{self._nonce}</Nonce><Auth>{auth}</Auth><UserID>{user}</UserID>"
            f"<Realm>{escape(self._realm)}</Realm></h:ClientAuth>"
        )

    def _post(
        self,
        service: str,
        action: str,
        args: Sequence[tuple[str, str]],
        creds: tuple[str, str] | None,
    ) -> Reply:
        service_type = SERVICE_PREFIX + service
        request = SoapRequest(
            "POST",
            self._prefix() + self._control(service),
            kind="read",
            headers=(("SOAPAction", f'"{service_type}#{action}"'),),
            envelope=envelope(service_type, action, args, self._header(creds)),
            keep_error_body=True,
        )
        try:
            text = self.transport.send(request)
        except HttpStatusError as exc:
            fault = _fault_reply(exc)
            if fault is not None:
                return fault
            raise self._post_failed(service, action, exc) from exc
        except RouterError as exc:
            raise self._post_failed(service, action, exc) from exc
        return parse_reply(text)

    @staticmethod
    def _post_failed(service: str, action: str, exc: RouterError) -> RouterError:
        return RouterError(
            what=f"{service}:{action} failed",
            why=exc.what,
            how="HTTP 401/503 means the box wants HTTP digest or is rate-limiting logins; "
            "HTTP 500 is a SOAP fault the box sent without a readable body. " + TR064_OFF_HINT,
        )

    def _adopt(self, challenge: Challenge | None) -> None:
        """Keep the nonce the box announced (every answer carries the next one)."""
        if challenge is not None and challenge.nonce:
            self._nonce = challenge.nonce
            self._realm = challenge.realm or self._realm

    def _deny(self, creds: tuple[str, str] | None) -> NotLoggedInError:
        """The login failed for good: remember it, so nothing more is sent by this instance."""
        if creds is None:
            self._denied = NotLoggedInError(
                what="the FRITZ!Box wants a login for this action",
                why="no FRITZ!Box credentials are stored",
                how="run `router login --driver fritzbox --host <box> --user <box user>`",
            )
        else:
            self._denied = NotLoggedInError(
                what="the FRITZ!Box rejected the login",
                why="its challenge was answered with a fresh nonce and refused",
                how="check the user name (the box's own user, not 'admin') and password",
            )
        return self._denied

    @staticmethod
    def _answer(service: str, action: str, reply: Reply) -> dict[str, str]:
        if reply.fault is not None:
            code, text = reply.fault
            raise Tr064Fault(
                what=f"{service}:{action} was refused by the box (UPnP error {code})",
                code=code,
                why=text,
                how="error 606 means the user lacks the right for this action",
            )
        if reply.values is None:
            raise RouterError(
                what=f"{service}:{action} got no response element", why="empty body", how=""
            )
        return reply.values

    def call(
        self, service: str, action: str, args: Sequence[tuple[str, str]] = ()
    ) -> dict[str, str]:
        """One TR-064 action. Answers the box's challenge once (a new nonce), never twice."""
        if self._denied is not None:
            raise self._denied
        creds = self._creds()
        for attempt in (1, 2):
            reply = self._post(service, action, args, creds)
            self._adopt(reply.challenge)
            if reply.challenge is None or reply.challenge.status != "Unauthenticated":
                return self._answer(service, action, reply)
            if creds is None or attempt == 2:
                raise self._deny(creds)
        raise AssertionError("unreachable")  # pragma: no cover

    # ── session ──────────────────────────────────────────────────────────────
    def login(self, user: str, password: str) -> None:
        self._login = (user, password)
        self._nonce = None
        self._denied = None
        self._radios_cache = None
        self.call(DEVICE_INFO, "GetInfo")

    def session_active(self) -> bool:
        return self._nonce is not None

    # ── public reads ─────────────────────────────────────────────────────────
    def _boxinfo(self) -> BoxInfo | None:
        if not self._boxinfo_read:
            try:
                self._boxinfo_cache = parse_boxinfo(self.transport.get(BOXINFO))
            except RouterError:
                self._boxinfo_cache = None  # a host given with its TR-064 port may not serve it
            except NetworkError as exc:
                # a silent web port leaves the TR-064 description to name the box
                self._boxinfo_cache = None
                self._web_port_error = exc
            self._boxinfo_read = True
        return self._boxinfo_cache

    def info(self) -> RouterInfo:
        box = self._boxinfo()
        macs: list[str] = []
        if box is not None:
            model, firmware, hardware = box.name, box.version, box.hardware
            lan = box.mac
        else:
            description = self._description()
            model, firmware, hardware, lan = description.model, "", "", description.mac
        if lan:
            macs.append(lan)
        for radio in self._radios_if_allowed():
            if radio.bssid and radio.bssid not in macs:
                macs.append(radio.bssid)
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=model,
            vendor=self.vendor,
            firmware=firmware,
            hardware=hardware,
            macs=macs,
        )

    def _radios_if_allowed(self) -> list[Radio]:
        """Radio BSSIDs belong to ``info()`` only when a login exists and works; a box that
        refuses them leaves the public identity as it is."""
        if self._creds() is None:
            return []
        try:
            return self._radios()
        except NotLoggedInError:
            return []
        except Tr064Fault as exc:
            if exc.code == ACTION_NOT_AUTHORIZED:
                return []
            raise

    # ── authenticated reads ──────────────────────────────────────────────────
    def uptime_s(self) -> int | None:
        return _int(self.call(DEVICE_INFO, "GetInfo").get("NewUpTime", ""))

    def _kind(self) -> str:
        """ "router" unless the model names a repeater / Powerline unit. The model is the TR-064
        description's (the document every TR-064 read fetches anyway, so no extra request);
        boxinfo only when the description names none."""
        if self._kind_cache is None:
            model = self._description().model
            if not model:
                box = self._boxinfo()
                model = box.name if box else ""
            self._kind_cache = unit_kind(model)
        return self._kind_cache

    def is_access_point(self) -> bool:
        return self._kind() != "router"

    def _require_router(self, what: str) -> None:
        if self._kind() != "router":
            raise unsupported(
                self.name, f"{what} (this {self._kind()} unit is not the network's router)"
            )

    def status(self) -> Status:
        uptime = self.uptime_s()
        router = self._kind() == "router"
        connection = self._wan() if router else None
        listed = self._description().services
        lan = (
            _list(self.call(LAN_HOST, "GetInfo").get("NewIPRouters", ""))
            if router and (not listed or LAN_HOST in listed)
            else []
        )
        wan = None
        if connection is not None:
            wan = WanInfo(
                ipv4=connection.get("NewExternalIPAddress") or None,
                dns=_list(connection.get("NewDNSServers", "")),
                mac=_mac_of(connection.get("NewMACAddress", "")),
            )
        extra: dict[str, Any] = {"device_kind": self._kind()}
        if connection is not None:
            extra["wan_connections"] = [
                {
                    "name": connection.get("NewName") or connection["service"],
                    "internet": True,
                    "status": connection.get("NewConnectionStatus") or None,
                    "ip": connection.get("NewExternalIPAddress") or None,
                    "dns": _list(connection.get("NewDNSServers", "")),
                    "uptime_s": _int(connection.get("NewUptime", "")),
                }
            ]
        return Status(
            router=self.info(),
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            wan=wan,
            lan_ip=lan[0] if lan else None,
            extra=extra,
        )

    def _wan(self) -> dict[str, str] | None:
        """The WAN connection that is up (IP first, then PPP); the first one that answers
        when none is; None when the box lists neither."""
        description = self._description().services
        found: list[dict[str, str]] = []
        for service in (WAN_IP, WAN_PPP):
            if description and service not in description:
                continue
            try:
                got = self.call(service, "GetInfo")
            except Tr064Fault:
                continue
            got["service"] = service.split(":")[0]
            if got.get("NewConnectionStatus") == "Connected":
                return got
            found.append(got)
        return found[0] if found else None

    def _hosts(self) -> list[Host]:
        count = _int(self.call(HOSTS, "GetHostNumberOfEntries").get("NewHostNumberOfEntries", ""))
        hosts: list[Host] = []
        for index in range(count or 0):
            got = self.call(HOSTS, "GetGenericHostEntry", (("NewIndex", str(index)),))
            mac = _mac_of(got.get("NewMACAddress", ""))
            if mac is None:
                continue
            hosts.append(
                Host(
                    mac=mac,
                    ip=got.get("NewIPAddress") or None,
                    name=got.get("NewHostName") or None,
                    source=got.get("NewAddressSource", ""),
                    interface=got.get("NewInterfaceType", ""),
                    active=_flag(got.get("NewActive", "")),
                    lease_s=_int(got.get("NewLeaseTimeRemaining", "")),
                )
            )
        return hosts

    def _radios(self) -> list[Radio]:
        if self._radios_cache is None:
            listed = self._description().services or DEFAULT_CONTROL
            numbers = sorted(int(m.group(1)) for s in listed if (m := _WLAN_SERVICE.match(s)))
            radios: list[Radio] = []
            seen: set[str] = set()
            for number in numbers:
                got = self.call(f"WLANConfiguration:{number}", "GetInfo")
                band = _band_of(got)
                bssid = _mac_of(got.get("NewBSSID", ""))
                radios.append(
                    Radio(
                        number=number,
                        enabled=_flag(got.get("NewEnable", "")),
                        ssid=got.get("NewSSID", ""),
                        channel=_int(got.get("NewChannel", "")) or 0,
                        band=band,
                        standard=got.get("NewStandard", ""),
                        bssid=bssid,
                        guest=band is not None and band in seen,
                    )
                )
                if band:
                    seen.add(band)
            self._radios_cache = radios
        return self._radios_cache

    def _radio_clients(self, radio: Radio) -> dict[str, tuple[str | None, int | None]]:
        service = f"WLANConfiguration:{radio.number}"
        total = _int(self.call(service, "GetTotalAssociations").get("NewTotalAssociations", ""))
        out: dict[str, tuple[str | None, int | None]] = {}
        for index in range(total or 0):
            got = self.call(
                service,
                "GetGenericAssociatedDeviceInfo",
                (("NewAssociatedDeviceIndex", str(index)),),
            )
            mac = _mac_of(got.get("NewAssociatedDeviceMACAddress", ""))
            speed = _int(got.get("NewX_AVM-DE_Speed", ""))
            if mac:
                out[mac] = (radio.band, speed * 1000 if speed else None)
        return out

    def _associations(self) -> dict[str, tuple[str | None, int | None]]:
        """MAC -> (band, link speed in kbit/s) of every associated Wi-Fi client. A radio the
        user may not read (UPnP 606) is skipped: the host list still says "802.11"."""
        out: dict[str, tuple[str | None, int | None]] = {}
        for radio in self._radios():
            try:
                out.update(self._radio_clients(radio))
            except Tr064Fault as exc:
                if exc.code != ACTION_NOT_AUTHORIZED:
                    raise
        return out

    def devices(self) -> list[Device]:
        hosts = self._hosts()
        associated = self._associations()
        out: list[Device] = []
        for host in hosts:
            wifi = host.interface == "802.11" or host.mac in associated
            band, speed = associated.get(host.mac, (None, None))
            out.append(
                Device(
                    mac=host.mac,
                    ip=host.ip,
                    hostname=host.name,
                    interface="wifi" if wifi else "lan",
                    band=band,
                    online=host.active,
                    speed_kbps=speed,
                    lease_expires=_expiry(host.lease_s) if host.source == "DHCP" else None,
                    static_ip=host.source.lower() == "static",
                )
            )
        return out

    def leases(self) -> list[Lease]:
        self._require_router("DHCP leases")
        return [
            Lease(
                mac=host.mac,
                ip=host.ip,
                hostname=host.name,
                kind="dynamic" if host.source == "DHCP" else "static",
                expires=_expiry(host.lease_s) if host.source == "DHCP" else None,
                active=host.active,
            )
            for host in self._hosts()
            if host.ip
        ]

    # ── settings areas (read-only) ───────────────────────────────────────────
    def area_keys(self, area: str) -> list[SettingSpec]:
        if area not in self.areas:
            return super().area_keys(area)
        keys = {
            "lan": {"ip": "the box's LAN address", "netmask": "LAN netmask"},
            "dhcp": {
                "enabled": "DHCP server on",
                "pool_start": "first pool address",
                "pool_end": "last pool address",
                "dns": "DNS servers handed out",
                "domain": "domain name",
                "reserved_addresses": "addresses kept out of the pool (IP only; TR-064 has no MAC)",
            },
        }.get(
            area,
            {
                "enabled": "radio on",
                "ssid": "name of the main network",
                "channel": "channel (0 = automatic)",
                "mode": "highest 802.11 standard",
                "networks": "every network of this band (main and guest)",
            },
        )
        return [SettingSpec(key, help_text, writable=False) for key, help_text in keys.items()]

    def read_area(self, area: str, show_secrets: bool = False) -> dict[str, Any]:
        if area in ("lan", "dhcp"):
            self._require_router(f"the {area} area")
        if area == "lan":
            got = self.call(LAN_HOST, "GetInfo")
            routers = _list(got.get("NewIPRouters", ""))
            return {
                "ip": routers[0] if routers else None,
                "netmask": got.get("NewSubnetMask") or None,
            }
        if area == "dhcp":
            got = self.call(LAN_HOST, "GetInfo")
            return {
                "enabled": _flag(got.get("NewDHCPServerEnable", "")),
                "pool_start": got.get("NewMinAddress") or None,
                "pool_end": got.get("NewMaxAddress") or None,
                "lease_time": None,
                "dns": _list(got.get("NewDNSServers", "")),
                "domain": got.get("NewDomainName") or None,
                "reserved_addresses": _list(got.get("NewReservedAddresses", "")),
            }
        if area in AREA_BANDS:
            return self._radio_area(AREA_BANDS[area])
        return super().read_area(area, show_secrets)

    def _radio_area(self, band: str) -> dict[str, Any]:
        mine = [radio for radio in self._radios() if radio.band == band]
        if not mine:
            raise unsupported(self.name, f"a {band} radio (this box lists none)")
        lead = next((radio for radio in mine if not radio.guest), mine[0])
        return {
            "enabled": lead.enabled,
            "ssid": lead.ssid or None,
            "channel": lead.channel or None,
            "auto_channel": lead.channel == 0,
            "mode": lead.standard or None,
            "networks": [
                {
                    "index": radio.number,
                    "ssid": radio.ssid,
                    "enabled": radio.enabled,
                    "guest": radio.guest,
                }
                for radio in mine
            ],
        }
