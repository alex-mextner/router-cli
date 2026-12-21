"""mikrotik — MikroTik RouterOS 7 through its REST API (``/rest``).

PROTOCOL (https://manual.mikrotik.com/docs/developer-guides/rest-api.md)
    Every console menu is a URL under ``/rest``: ``/ip/address`` is ``/rest/ip/address``.
    Authentication is HTTP Basic on every request (no session, no cookie): the same
    ``Authorization`` header goes on each call, so there is nothing to log out of. The user's
    group needs the ``rest-api`` and ``api`` policies (plus ``read``; ``write`` for the lease
    plans). ``GET`` is ``print`` and answers a list of records (a menu without records, such as
    ``/system/identity``, answers one object); every value in an answer is a STRING, booleans
    included (``"true"``/``"false"``). ``PUT`` is ``add``, ``PATCH`` ``set`` (by ``.id``, ``*1A``)
    and ``DELETE`` ``remove``; a body needs ``Content-Type: application/json``.

    Reads used: ``system/resource``, ``system/identity``, ``system/routerboard`` (absent on a
    CHR / x86), ``interface`` (name, type, MAC), ``ip/address``, ``ip/dhcp-client`` (WAN),
    ``ip/route`` (WAN fallback), ``ip/arp``, ``ip/dhcp-server/lease``, ``ip/neighbor``, and the
    Wi-Fi registration table: ``interface/wifi/registration-table`` (the ``wifi`` /
    ``wifi-qcom`` packages) and ``interface/wireless/registration-table`` (the legacy
    ``wireless`` package) with ``interface/wireless`` for the band.

    Writes are static DHCP leases only (the one write shape the REST documentation spells out
    next to the console's own description of a static lease): ``PUT /rest/ip/dhcp-server/lease``
    ``{"address", "mac-address", "comment"}``, ``PATCH .../lease/<id>`` and ``DELETE
    .../lease/<id>``; a client's live dynamic lease is turned static in place with the console's
    ``make-static`` command (``POST .../lease/make-static {"numbers": "<id>"}``), so no lease is
    ever deleted to make room. Like every driver they are returned as a plan.

DETECTION
    ``probe`` is one GET of ``/``: RouterOS's web server answers it with the WebFig landing page
    whose title names RouterOS ("RouterOS router configuration page"). ``/rest`` itself is no
    signature: unauthenticated it answers a bare ``401`` + ``WWW-Authenticate: Basic`` that any
    other box can send, and the transport does not hand a driver an error's headers or body. A
    router that serves REST only over HTTPS with ``index-secure=no`` answers ``/`` with a 403 and
    is not detected: name it with ``--driver mikrotik`` and give an ``https://`` host.

CAVEATS
    * REST over plain HTTP is switchable (``/ip/service/webserver set rest-plain=no`` answers
      ``403``): the driver then says to use ``--host https://<router>``. Basic credentials over
      plain HTTP are readable on the LAN; the docs advise HTTPS. LAN HTTPS certificates are not
      verified (``http.lan_tls_context``).
    * The transport turns every HTTP error into a ``RouterError`` carrying the status code and
      drops the body, so "this menu does not exist" (REST: 400) and other refusals look alike.
      Optional reads (routerboard, a Wi-Fi package that is not installed) therefore treat any
      refusal other than 400/404 is an error (403 and a proxy's 429/503 included).
    * ``raw_get`` redacts secret-looking keys and code fields itself (``--show-secrets`` cannot
      reveal them), by the plain path it requests and by what each record looks like.
    * ``login`` repeats the identity request without credentials and wants a 401: the transport
      strips ``Authorization`` on a redirect to another origin, so an answer that ignores it is
      not the router's. A lease write is preceded by a read of its record (``Deferred``).
    * Credentials: the saved host loses an ``https://`` scheme (``credentials.json`` keys by bare
      host), so a router that is HTTPS-only needs ``--host https://...`` (or ``ROUTER_CLI_HOST``)
      on every command until the credential store keeps the scheme.
    * Verified against fixtures only: no RouterOS device was available while writing it; the
      fixtures follow the field names of the CLI reference.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, ClassVar

from .._errors import (
    MissingTargetError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UsageError,
)
from ..http import REDACTED, HttpRequest, Kind, Transport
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
from .base import BaseDriver, Capability, Deferred, Step, WritePlan

Row = dict[str, str]

REST = "/rest"
IDENTITY = "/rest/system/identity"
LEASES = "/rest/ip/dhcp-server/lease"
ROUTES = "/rest/ip/route?dst-address=0.0.0.0/0&routing-table=main"
_STATUS = re.compile(r"answered HTTP (\d{3})")
_ID = re.compile(r"\*[0-9A-Fa-f]+")
_TIME_TOKEN = re.compile(r"(\d+)(ms|us|w|d|h|m|s)")
_CLOCK_TIME = re.compile(r"(?:(\d+)d)?(\d+):(\d\d):(\d\d)")
_SIGNAL = re.compile(r"-?\d+")
_RATE_MBPS = re.compile(r"(\d+(?:\.\d+)?)\s*Mbps")
_VERSION = re.compile(r"RouterOS\s+v?(\d+\.\d+(?:\.\d+)?)")
_TITLE = re.compile(r"<title>([^<]*)</title>", re.I)
_LUCI = re.compile(r"cgi-bin/luci|luci-static")
_SECONDS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


class MikroTik(BaseDriver):
    name: ClassVar[str] = "mikrotik"
    title: ClassVar[str] = "MikroTik RouterOS 7 (REST API)"
    vendor: ClassVar[str] = "MikroTik"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.RESERVE,
            Capability.LOGIN,
            Capability.RAW,
        }
    )
    reservation_names: ClassVar[bool] = True  # the lease's `comment`
    notes: ClassVar[list[str]] = [
        "needs stored credentials (`router login --driver mikrotik`): REST is HTTP Basic on every "
        "request; the user's group needs the rest-api and api policies (read for reads, "
        "write for static leases)",
        "REST can be off over plain HTTP (rest-plain=no): use `--host https://<router>`",
        "reads: system, interfaces and their MACs, ARP, DHCP leases, Wi-Fi registration table "
        "(wifi and legacy wireless packages), neighbours; writes: static DHCP leases only",
        "verified against fixtures only; no RouterOS device was available while writing it",
    ]

    def __init__(self, transport: Transport, credentials: Any = None) -> None:
        super().__init__(transport, credentials)
        self._auth: str | None = None
        self._info: RouterInfo | None = None
        self._uplink_cache: _Uplink | None = None

    # ── REST plumbing ────────────────────────────────────────────────────────
    def _authorization(self) -> str:
        if self._auth is None:
            creds = self.credentials() if self.credentials else None
            if creds is None:
                raise NotLoggedInError(
                    what="no MikroTik credentials stored",
                    why="every REST request carries the user's name and password (HTTP Basic)",
                    how="run `router login --driver mikrotik --host <router>`",
                )
            self._auth = _basic(*creds)
        return self._auth

    def login(self, user: str, password: str) -> None:
        self._auth = _basic(user, password)
        try:
            identity = self._get(IDENTITY, kind="login")
            if not isinstance(identity, dict) or "name" not in identity:
                raise RouterError(
                    what="the host did not answer like RouterOS's REST API",
                    why=f"/rest/system/identity returned {json.dumps(identity)[:80]}",
                    how="check the address, and that it is a RouterOS 7 router (`router detect`)",
                )
            self._require_credentials_matter()
        except RouterCliError:
            self._auth = None
            raise

    def _require_credentials_matter(self) -> None:
        """The same question without credentials must be refused. Every request refuses a redirect
        to another origin (``same_origin_only``), so this is the second layer: a host that
        answers the identity question whatever the ``Authorization`` header says (a proxy or
        captive page in front of the router) is not checking credentials, and is not the router
        that was asked."""
        bare = HttpRequest(
            "GET",
            IDENTITY,
            kind="login",
            headers=(("Accept", "application/json"),),
            same_origin_only=True,
        )
        try:
            self.transport.send(bare)
        except RouterError as exc:
            if _status_of(exc) == 401:
                return
            raise _translate(exc, self.host) from exc
        raise RouterError(
            what="the host answered without credentials, so it is not the router that was asked",
            why="a RouterOS REST API refuses a request without credentials",
            how=f"check the address (`--host {_bare(self.host)}`) and that no redirect "
            "or proxy sits in front of the router",
        )

    def session_active(self) -> bool:
        return self._auth is not None

    def _request(
        self, method: str, path: str, kind: Kind, body: dict[str, Any] | None = None
    ) -> HttpRequest:
        headers = (("Authorization", self._authorization()), ("Accept", "application/json"))
        # a redirect to another origin is refused, never followed: the login is verified by the
        # answer of the host that was asked, and a foreign host's JSON must not count as it
        return HttpRequest(
            method, path, kind=kind, json_body=body, headers=headers, same_origin_only=True
        )

    def _get(self, path: str, kind: Kind = "read") -> Any:
        request = self._request("GET", path, kind)
        try:
            text = self.transport.send(request)
        except RouterError as exc:
            raise _translate(exc, self.host) from exc
        if request.method != "GET" and not text:
            return None  # a DELETE's empty answer (and a dry run's)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise RouterError(
                what=f"the router's answer to {path} is not JSON",
                why=f"{len(text)} bytes of something else",
                how="is this really RouterOS 7 with the REST API? try `router detect`",
            ) from exc

    def _rows(self, path: str) -> list[Row]:
        """A menu's records (a menu without records answers one object: one row)."""
        data = self._get(path)
        if not isinstance(data, (list, dict)):
            raise RouterError(
                what=f"the router's answer to {path} is not a table",
                why=f"got {json.dumps(data)[:40]}",
                how="is this really RouterOS 7 with the REST API? try `router detect`",
            )
        items = data if isinstance(data, list) else [data]
        if not all(isinstance(item, dict) for item in items):
            raise RouterError(
                what=f"the router's answer to {path} is not a table of records",
                why=f"got {json.dumps(items)[:40]}",
                how="is this really RouterOS 7 with the REST API? try `router detect`",
            )
        return [
            {str(k): _text(v) for k, v in item.items()} for item in items if isinstance(item, dict)
        ]

    def _object(self, path: str) -> Row:
        rows = self._rows(path)
        return rows[0] if rows else {}

    def _try_rows(self, path: str) -> list[Row] | None:
        """Like ``_rows`` for a menu that may not exist on this router (no Wi-Fi package, no
        routerboard on a CHR): a 400/404 is "not there"; any other refusal (403, a proxy's 429/503)
        is an error, so a transient failure is never mistaken for missing data."""
        try:
            return self._rows(path)
        except _Refused as exc:
            if exc.status in (400, 404):  # RouterOS answers 400 for a menu it does not have
                return None
            raise

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        try:
            text = transport.get("/")
        except RouterError:
            return None
        title = _TITLE.search(text)
        if not title or "RouterOS" not in title.group(1) or _LUCI.search(text):
            return None  # (a LuCI page can carry "RouterOS" in a title through its hostname)
        version = _VERSION.search(text) or _VERSION.search(title.group(1))
        return f"MikroTik RouterOS {version.group(1)}" if version else "MikroTik RouterOS"

    def preflight(self) -> str | None:
        """Refuse a RouterOS older than 7 (no REST API) before a password is typed."""
        try:
            text = self.transport.get("/")
        except RouterError:
            return None
        version = _VERSION.search(text)
        if version and int(version.group(1).split(".")[0]) < 7:
            raise RouterError(
                what=f"this router runs RouterOS {version.group(1)}, which has no REST API",
                why="the REST API arrived with RouterOS 7",
                how="upgrade to RouterOS 7, or manage it with another tool",
            )
        return f"RouterOS {version.group(1)}" if version else None

    # ── reads ────────────────────────────────────────────────────────────────
    def info(self) -> RouterInfo:
        if self._info is None:
            self._info = self._read_info()
        return self._info

    def _read_info(self) -> RouterInfo:
        resource = self._object(f"{REST}/system/resource")
        board = self._try_rows(f"{REST}/system/routerboard")
        routerboard = board[0] if board else {}
        has_board = routerboard.get("routerboard", "true") != "false"
        version = resource.get("version", "")
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=(routerboard.get("model") if has_board else "") or resource.get("board-name", ""),
            vendor="MikroTik",
            firmware=f"RouterOS {version}" if version else "",
            hardware=resource.get("board-name", "") or resource.get("architecture-name", ""),
            serial=routerboard.get("serial-number", "") if has_board else "",
            macs=self._macs(),
        )

    def _interfaces(self) -> list[Row]:
        return self._rows(f"{REST}/interface")

    def _macs(self, interfaces: list[Row] | None = None) -> list[str]:
        """The router's own MACs, the LAN one first: the interface of the first static private
        address (the bridge in the default configuration), then every other interface."""
        interfaces = interfaces if interfaces is not None else self._interfaces()
        by_name = {row.get("name", ""): row for row in interfaces}
        lan = self._lan(interfaces)
        ordered: list[Row] = []
        if lan is not None and lan[1] in by_name:
            ordered.append(by_name[lan[1]])
        ordered += [r for r in interfaces if r.get("type") == "bridge"]
        ordered += interfaces
        macs: list[str] = []
        for row in ordered:
            mac = _mac(row.get("mac-address"))
            if mac and mac not in macs:
                macs.append(mac)
        return macs

    def _lan(self, interfaces: list[Row] | None = None) -> tuple[str, str] | None:
        """(address, interface) of the LAN: the first static private address that is not on the
        uplink (a bridge may be both, as on an access point)."""
        interfaces = interfaces if interfaces is not None else self._interfaces()
        bridges = {r.get("name") for r in interfaces if r.get("type") == "bridge"}
        avoid = {i for i in self._uplink().interfaces if i not in bridges}
        return _lan_address(self._rows(f"{REST}/ip/address"), avoid)

    def status(self) -> Status:
        resource = self._object(f"{REST}/system/resource")
        identity = self._object(f"{REST}/system/identity")
        uptime = _ros_seconds(resource.get("uptime", "")) or None  # "500ms" parses to 0: unknown
        lan = self._lan()
        extra: dict[str, Any] = {
            "identity": identity.get("name"),
            "board": resource.get("board-name"),
            "architecture": resource.get("architecture-name"),
            "cpu_load_percent": _int(resource.get("cpu-load")),
            "memory": {
                "free": _int(resource.get("free-memory")),
                "total": _int(resource.get("total-memory")),
            },
        }
        try:
            extra["neighbors"] = [asdict(n) for n in self.neighbors()]
        except RouterError:
            extra["neighbors"] = []
        return Status(
            router=self.info(),
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            wan=self._wan(),
            lan_ip=lan[0] if lan else None,
            extra=extra,
        )

    def uptime_s(self) -> int | None:
        return _ros_seconds(self._object(f"{REST}/system/resource").get("uptime", "")) or None

    def _uplink(self) -> _Uplink:
        if self._uplink_cache is None:
            self._uplink_cache = self._read_uplink()
        return self._uplink_cache

    def _read_uplink(self) -> _Uplink:
        """What the router reaches the internet through: the gateways and interfaces of its
        enabled DHCP clients that add a default route and of its active default routes, best
        route first (a PPPoE route names only the tunnel interface, a static one both)."""
        uplink = _Uplink()
        for row in self._try_rows(f"{REST}/ip/dhcp-client") or []:
            if _adds_default_route(row):
                uplink.note(row.get("gateway"), row.get("interface"))
        # filtered on the router: a full BGP table is not something to download for this
        routes = self._try_rows(f"{REST}/ip/route?dst-address=0.0.0.0/0&routing-table=main")
        active = [r for r in routes or [] if _flag(r.get("active"))]
        for route in sorted(active, key=lambda r: _int(r.get("distance")) or 0):
            gateway, iface = _next_hop(route)
            uplink.note(gateway, iface, route=True)
        return uplink

    def _wan(self) -> WanInfo | None:
        routes = self._uplink().routes
        best = routes[0][1] if routes else None
        for row in self._try_rows(f"{REST}/ip/dhcp-client") or []:
            if _is_wan_client(row, best):
                wan = self._wan_from_client(row)
                if wan is not None:
                    return wan
        return self._wan_from_default_route()

    def _wan_from_client(self, row: Row) -> WanInfo | None:
        address, _, prefix = row.get("address", "").partition("/")
        if not is_ipv4(address):
            return None
        dns = [row[k] for k in ("primary-dns", "secondary-dns") if is_ipv4(row.get(k, ""))]
        iface = next((r for r in self._interfaces() if r.get("name") == row.get("interface")), {})
        return WanInfo(
            ipv4=address,
            netmask=row.get("netmask") or _mask(prefix),
            gateway=row.get("gateway") or None,
            dns=dns,
            mac=_mac(iface.get("mac-address")),
        )

    def _wan_from_default_route(self) -> WanInfo | None:
        """No bound DHCP client (static or PPPoE uplink): the best active default route says
        through which gateway and interface the router reaches out; the address is the one on
        that interface that can reach the gateway (an uplink port may carry a second, management
        address for a modem)."""
        uplink = self._uplink()
        if not uplink.routes:
            return None
        gateway, iface = uplink.routes[0]
        wan = WanInfo(gateway=gateway)
        chosen = _uplink_address(self._rows(f"{REST}/ip/address"), iface, gateway)
        if chosen is not None:
            wan.ipv4, wan.netmask = chosen
        return wan if wan.ipv4 or wan.gateway else None

    def neighbors(self) -> list[Neighbor]:
        """What MNDP/CDP/LLDP discovery on the router heard (``ip/neighbor``)."""
        out = []
        for row in self._rows(f"{REST}/ip/neighbor"):
            out.append(
                Neighbor(
                    mac=_mac(row.get("mac-address")),
                    ip=_first_ipv4(row.get("address4") or row.get("address")),
                    identity=row.get("identity") or None,
                    platform=row.get("platform") or None,
                    board=row.get("board") or None,
                    version=row.get("version") or None,
                    interface=row.get("interface") or None,
                )
            )
        return out

    def _registrations(self) -> list[Device]:
        """Wi-Fi clients from the ``wifi`` package's table and the legacy ``wireless`` one."""
        # `wifi` since 7.13, `wifiwave2` on the same hardware before; both have the same columns
        modern = [
            *(self._try_rows(f"{REST}/interface/wifi/registration-table") or []),
            *(self._try_rows(f"{REST}/interface/wifiwave2/registration-table") or []),
        ]
        out = [d for d in (_modern_station(r) for r in modern) if d is not None]
        return out + self._legacy_registrations()

    def _legacy_registrations(self) -> list[Device]:
        legacy = self._try_rows(f"{REST}/interface/wireless/registration-table")
        if not legacy:
            return []
        bands = {
            r.get("name"): _band(r.get("band", "")) or _band_of_frequency(r.get("frequency"))
            for r in self._try_rows(f"{REST}/interface/wireless") or []
        }
        return [d for d in (_legacy_station(r, bands) for r in legacy) if d is not None]

    def _lease_rows(self) -> list[Row]:
        return [
            r
            for r in self._rows(LEASES)
            if is_mac(r.get("mac-address", "")) or r.get("active-mac-address")
        ]

    def devices(self) -> list[Device]:
        interfaces = self._interfaces()
        own = set(self._macs(interfaces))
        uplink = self._uplink()
        bridges = {r.get("name") or "" for r in interfaces if r.get("type") == "bridge"}
        by_mac: dict[str, Device] = {}
        for row in self._rows(f"{REST}/ip/arp"):
            dev = _arp_device(row, own, uplink, bridges)
            if dev is not None:
                by_mac[dev.mac] = dev
        for row in self._lease_rows():
            _merge_lease(by_mac, row, own)
        for sta in self._registrations():
            _merge_station(by_mac, sta)
        return list(by_mac.values())

    def leases(self) -> list[Lease]:
        out: list[Lease] = []
        for row in self._lease_rows():
            mac = _mac(row.get("active-mac-address")) or _mac(row.get("mac-address"))
            static = _is_static(row)
            ip = _first_ipv4(row.get("address")) if static else None
            ip = ip or _first_ipv4(row.get("active-address")) or _first_ipv4(row.get("address"))
            if not mac or not ip:
                continue
            if static and _flag(row.get("disabled")):
                continue  # a disabled static lease is in no effect: not a reservation
            out.append(
                Lease(
                    mac=mac,
                    ip=ip,
                    hostname=row.get("host-name") or row.get("comment") or None,
                    kind="reservation" if static else "dynamic",
                    expires=_expires_at(row.get("expires-after")),
                    active=row.get("status") == "bound",
                )
            )
        return out

    def _static_leases(self) -> list[Row]:
        return [r for r in self._rows(LEASES) if _is_static(r) and _id_of(r) is not None]

    def reservations(self) -> list[Reservation]:
        out = []
        for row in self._static_leases():
            mac, ip = _mac(row.get("mac-address")), _first_ipv4(row.get("address"))
            if mac and ip and not _flag(row.get("disabled")):
                out.append(
                    Reservation(mac=mac, ip=ip, name=row.get("comment") or None, slot=row[".id"])
                )
        return out

    # ── raw ──────────────────────────────────────────────────────────────────
    def raw_pages(self) -> dict[str, str]:
        return {
            "system/resource": "version, board, uptime, CPU and memory",
            "system/identity": "the router's name",
            "system/routerboard": "model, serial, firmware (not on a CHR)",
            "interface": "every interface with its MAC",
            "ip/address": "addresses (the LAN one gives lan_ip)",
            "ip/arp": "the ARP table",
            "ip/dhcp-server/lease": "DHCP leases and static leases",
            "ip/dhcp-client": "the uplink's DHCP lease (WAN)",
            "ip/neighbor": "discovered neighbours (MNDP/CDP/LLDP)",
            "interface/wifi/registration-table": "Wi-Fi clients (wifi package)",
            "interface/wireless/registration-table": "Wi-Fi clients (legacy wireless package)",
        }

    def raw_get(self, path: str) -> str:
        """The JSON a read-only REST path answers, pretty-printed, with every secret-looking
        value (passwords, keys, PSKs, tokens: RouterOS shows them to a user with the
        ``sensitive`` policy) replaced. ``ip/arp`` and ``/rest/ip/arp`` are the same menu; the
        path guard still refuses reboot/reset/... paths. The menu is the one the path resolves
        to (a path with dot segments, empty segments or percent escapes is refused, so what is
        redacted is what is requested); what the answer itself looks like (code fields, a
        community table, an environment variable) is redacted wherever it was served from."""
        text, menu = _resolve(path)
        return json.dumps(_redacted(self._get(text), _path_fields(menu)), indent=2, sort_keys=True)

    # ── write plans: static DHCP leases ──────────────────────────────────────
    def _write(self, method: str, path: str, body: dict[str, Any] | None = None) -> HttpRequest:
        return self._request(method, path, "write", body)

    def _plan(self, summary: str, steps: list[Step], destructive: bool = False) -> WritePlan:
        return WritePlan(
            summary=summary,
            steps=[*steps],
            destructive=destructive,
            notes=["the request shapes follow the RouterOS REST documentation, not a capture"],
            verified=False,
        )

    def plan_reserve(self, mac: str, ip: str, name: str | None) -> WritePlan:
        mac, ip = normalize_mac(mac), validate_ipv4(ip)
        comment = name.strip() if name and name.strip() else None
        leases = self._rows(LEASES)
        _refuse_taken(leases, mac, ip)
        plan = self._plan_reserve(_leases_of(leases, mac), mac, ip, comment)
        busy = next((r for r in leases if _is_dynamic_holder(r, mac, ip)), None)
        if plan.steps and busy is not None:
            plan.notes.append(
                f"{ip} is leased to {_mac_of(busy)} right now; the static "
                "lease takes effect when that lease ends"
            )
        return plan

    def _plan_reserve(self, mine: list[Row], mac: str, ip: str, comment: str | None) -> WritePlan:
        """One MAC's leases decide: an existing static lease is brought in line; a live dynamic
        lease (on a server no static lease of the MAC already covers) is made static in place;
        otherwise a static lease is added."""
        static = [r for r in mine if _is_static(r)]
        dynamic = [r for r in mine if _flag(r.get("dynamic")) and not _covered(r, static)]
        if _edits_static(static, dynamic, ip):
            return self._plan_update(static, mac, ip, comment)
        if dynamic:
            return self._plan_make_static(dynamic, mac, ip, comment)
        body: dict[str, Any] = {"address": ip, "mac-address": mac.upper()}
        if comment is not None:
            body["comment"] = comment
        return self._plan(
            f"reserve {ip} for {mac}",
            [self._still_new(mine, mac, ip), self._write("PUT", LEASES, body)],
        )

    def _plan_make_static(
        self, dynamic: list[Row], mac: str, ip: str, comment: str | None
    ) -> WritePlan:
        """``make-static`` turns the live lease into a static one in place: the client never
        loses its lease, and nothing is deleted."""
        row = _live_lease(dynamic, mac, ip)
        steps: list[Step] = [
            self._unchanged(row),
            self._write("POST", f"{LEASES}/make-static", {"numbers": row[".id"]}),
        ]
        changes: dict[str, Any] = {}
        if _first_ipv4(row.get("address")) != ip:
            changes["address"] = ip
        if comment is not None:
            changes["comment"] = comment
        if changes:
            steps.append(self._write("PATCH", f"{LEASES}/{row['.id']}", changes))
        plan = self._plan(f"make the lease of {mac} static at {ip}", steps)
        plan.notes.append(
            "the client's lease becomes static in place; it moves to the new address "
            "when it next renews or reconnects. The steps are separate requests: if the "
            "second fails, the lease stays static at its old address (`router leases`)"
        )
        return plan

    def _plan_update(self, static: list[Row], mac: str, ip: str, comment: str | None) -> WritePlan:
        """Bring the MAC's existing static lease in line."""
        row = _static_lease(static, mac, ip, comment)
        changes = _static_changes(row, ip, comment) if row else {}
        if row is None or not changes:
            return WritePlan(summary=f"{mac} is already reserved at {ip}; nothing to do")
        return self._plan(
            f"update the static lease {row['.id']}: {mac} -> {ip}",
            [
                self._unchanged(row, whole=True),
                self._write("PATCH", f"{LEASES}/{row['.id']}", changes),
            ],
        )

    def plan_unreserve(self, mac: str) -> WritePlan:
        mac = normalize_mac(mac)
        rows = [r for r in self._static_leases() if _mac(r.get("mac-address")) == mac]
        if not rows:
            raise MissingTargetError(
                what=f"{mac} has no static lease", why="", how="`router leases`"
            )
        shown = ", ".join(_first_ipv4(r.get("address")) or "?" for r in rows)
        return self._plan(
            f"remove the static lease of {mac} ({shown})",
            [
                step
                for r in rows
                for step in (self._unchanged(r), self._write("DELETE", f"{LEASES}/{r['.id']}"))
            ],
            destructive=True,
        )

    # ── the plan is checked again just before it writes ──────────────────────
    def _unchanged(self, row: Row, whole: bool = False) -> Deferred:
        """Immediately before a write to the record ``row`` was planned from: it is still that
        record (id, MAC, address, static or dynamic, server; with ``whole`` also its comment
        and enabled state). RouterOS reuses record ids, and an administrator may edit leases
        while the plan waits, so a stale plan could rewrite or delete another client's lease."""
        planned = _lease_state(row, whole)

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            try:
                now = self._object(f"{LEASES}/{row['.id']}")
            except _Refused as exc:
                if exc.status not in (400, 404):  # the record is gone: also a change
                    raise
                now = {}
            if _lease_state(now, whole) != planned:
                raise _lease_changed(f"the lease {row['.id']}")
            return []

        return Deferred(f"before writing, re-read lease {row['.id']} and stop if it changed", check)

    def _still_new(self, mine: list[Row], mac: str, ip: str) -> Deferred:
        """Immediately before a lease is added: the MAC still has the leases it had (none that
        an edit could now be duplicating) and no other client holds a static lease at ``ip``."""
        planned = [_lease_state(r, True) for r in mine]

        def check(transport: Transport, previous: str) -> list[HttpRequest]:
            leases = self._rows(LEASES)
            _refuse_taken(leases, mac, ip)
            if [_lease_state(r, True) for r in _leases_of(leases, mac)] != planned:
                raise _lease_changed(f"the leases of {mac}")
            return []

        return Deferred(
            f"before adding, re-read the leases of {mac} and stop if they changed", check
        )


@dataclass
class Neighbor:
    """One ``ip/neighbor`` record: a device that announced itself on a LAN interface."""

    mac: str | None
    ip: str | None
    identity: str | None
    platform: str | None
    board: str | None
    version: str | None
    interface: str | None


def _is_static(row: Row) -> bool:
    """Explicitly static: a record that does not say is never taken for one (a delete target)."""
    return row.get("dynamic", "").lower() in ("false", "no")


def _edits_static(static: list[Row], dynamic: list[Row], ip: str) -> bool:
    """Whether the request is an edit of the MAC's static lease (it has the address, or is the
    only lease there is) rather than the conversion of a live dynamic one. A static lease on one
    server and a live lease on another with the address held by neither is ambiguous."""
    if any(_first_ipv4(r.get("address")) == ip for r in static):
        return True
    if any(_first_ipv4(r.get("address")) == ip for r in dynamic):
        return False
    if static and dynamic:
        raise UsageError(
            what="this device has a static lease and a live lease on different DHCP servers",
            why=f"neither is at {ip}, and router-cli cannot tell which one to move",
            how="`router unreserve` it first, or ask for the address one of them has",
        )
    return bool(static)


def _servers(rows: list[Row]) -> str:
    return ", ".join(r.get("server") or "all" for r in rows)


def _several_live(mac: str, ip: str, pool: list[Row], at_ip: bool) -> UsageError:
    if at_ip:
        return UsageError(
            what=f"{mac} has a lease at {ip} on several DHCP servers ({_servers(pool)})",
            why="router-cli cannot tell which of them is meant",
            how="`router reserve` it after the device has disconnected from the others",
        )
    return UsageError(
        what=f"{mac} holds leases on several DHCP servers ({_servers(pool)})",
        why=f"none of them is at {ip}, and router-cli cannot tell which one is meant",
        how="reserve the address it already has on that server, or `router reserve` "
        "after it has disconnected from the others",
    )


def _live_lease(dynamic: list[Row], mac: str, ip: str) -> Row:
    """The live lease ``make-static`` acts on: the one at ``ip`` (the bound one when several
    are), else the bound one. Two candidates, such as one MAC and address on two DHCP servers,
    are ambiguous: there is no telling which is meant."""
    ranked = sorted(
        dynamic,
        key=lambda r: (_first_ipv4(r.get("address")) != ip, r.get("status") != "bound"),
    )
    held = [r for r in ranked if r.get("status") == "bound"]
    at_ip = [r for r in ranked if _first_ipv4(r.get("address")) == ip]
    pool = ([r for r in at_ip if r in held] or at_ip) if at_ip else held
    if len(pool) > 1:
        raise _several_live(mac, ip, pool, bool(at_ip))
    return ranked[0]


def _static_lease(static: list[Row], mac: str, ip: str, comment: str | None) -> Row | None:
    """The static lease an edit to ``ip`` is about; None when nothing needs editing. With one
    per DHCP server the one that has the requested address is meant (of several that do, the
    one that differs from the request); with none of them there is no telling which to move."""
    at_ip = [r for r in static if _first_ipv4(r.get("address")) == ip]
    if len(at_ip) > 1:
        differing = [r for r in at_ip if _static_changes(r, ip, comment)]
        if len(differing) > 1:
            raise UsageError(
                what=f"{mac} has {len(differing)} static leases at {ip} that differ from the "
                f"request (servers: {_servers(differing)})",
                why="router-cli cannot tell which of them is meant",
                how="`router unreserve` it, then reserve the address you want",
            )
        return differing[0] if differing else None
    if at_ip:
        return at_ip[0]
    if len(static) > 1:
        raise UsageError(
            what=f"{mac} has {len(static)} static leases (servers: {_servers(static)})",
            why=f"none of them is for {ip}, and router-cli cannot tell which to move",
            how="`router unreserve` it, then reserve the address you want",
        )
    return static[0]


def _mac_of(row: Row) -> str | None:
    return _mac(row.get("mac-address"))


def _leases_of(leases: list[Row], mac: str) -> list[Row]:
    """The records of ``mac`` that can be addressed by id."""
    return [r for r in leases if _mac_of(r) == mac and _id_of(r)]


def _lease_state(row: Row, whole: bool = False) -> tuple[object, ...]:
    """What a lease plan depends on, normalised: the record's identity, and with ``whole`` the
    fields a plan edits."""
    identity: tuple[object, ...] = (
        row.get(".id"),
        _mac_of(row),
        _first_ipv4(row.get("address")),
        _flag(row.get("dynamic")),
        row.get("server") or "all",
    )
    return (*identity, row.get("comment") or "", _flag(row.get("disabled"))) if whole else identity


def _lease_changed(what: str) -> RouterError:
    return RouterError(
        what=f"{what} changed since this plan was made",
        why="another administrator (or the router) edited the leases; the plan would now act "
        "on a different record",
        how="run the command again",
    )


def _static_changes(row: Row, ip: str, comment: str | None) -> dict[str, Any]:
    """What it takes to bring a static lease to ``ip`` (and ``comment``), enabled."""
    changes: dict[str, Any] = {}
    if _first_ipv4(row.get("address")) != ip:
        changes["address"] = ip
    if comment is not None and row.get("comment") != comment:
        changes["comment"] = comment
    if _flag(row.get("disabled")):
        changes["disabled"] = "no"
    return changes


def _refuse_taken(leases: list[Row], mac: str, ip: str) -> None:
    """A static lease of another client at ``ip`` would hand out the same address twice."""
    for row in leases:
        if _flag(row.get("dynamic")) or _first_ipv4(row.get("address")) != ip:
            continue
        if _mac_of(row) != mac:
            raise UsageError(
                what=f"{ip} is already reserved for {_mac_of(row) or 'another client'}",
                why="two static leases would hand out the same address",
                how="unreserve it first",
            )


def _is_dynamic_holder(row: Row, mac: str, ip: str) -> bool:
    """Another client's dynamic lease that has ``ip`` right now."""
    if not _flag(row.get("dynamic")) or _mac_of(row) == mac:
        return False
    return ip in (_first_ipv4(row.get("active-address")), _first_ipv4(row.get("address")))


def _covered(dynamic: Row, static: list[Row]) -> bool:
    """Whether a static lease of the same MAC already serves ``dynamic``'s DHCP server
    (``all`` serves every server): making this one static too would leave two."""
    server = dynamic.get("server") or "all"
    return any((r.get("server") or "all") in (server, "all") for r in static)


def _adds_default_route(client: Row) -> bool:
    """An enabled DHCP client; one kept only to reach a modem's admin page does not count."""
    return not _flag(client.get("disabled")) and client.get("add-default-route") != "no"


def _is_wan_client(row: Row, best_interface: str | None) -> bool:
    """A bound client on the best route's interface (another one is a backup link, not the WAN)."""
    if row.get("status") != "bound" or not _adds_default_route(row):
        return False
    return not best_interface or row.get("interface") == best_interface


def _next_hop(route: Row) -> tuple[str, str]:
    """(gateway, interface) of a next hop: `10.0.0.1%ether1`, `10.0.0.1` or `pppoe-out1`."""
    text = route.get("immediate-gw") or route.get("gateway", "")
    gateway, percent, iface = text.partition("%")
    if percent:
        return gateway, iface
    return (text, "") if is_ipv4(text) else ("", text)


def _modern_station(row: Row) -> Device | None:
    mac = _mac(row.get("mac-address"))
    if not mac:
        return None
    return Device(
        mac=mac,
        ip=_first_ipv4(row.get("dhcp-address")),
        hostname=row.get("dhcp-hostname") or None,
        interface="wifi",
        band=_band(row.get("band", "").split(",")[0]),
        rssi_dbm=_signal(row.get("signal")),
        connected_s=_ros_seconds(row.get("uptime", "")),
    )


def _legacy_station(row: Row, bands: dict[str | None, str | None]) -> Device | None:
    mac = _mac(row.get("mac-address"))
    if not mac:
        return None
    rate = _RATE_MBPS.search(row.get("tx-rate", ""))
    kbps = None
    if rate and len(rate.group(1)) < 9:  # an absurd number is not a rate
        kbps = int(float(rate.group(1)) * 1000)
    return Device(
        mac=mac,
        interface="wifi",
        band=bands.get(row.get("interface")),
        rssi_dbm=_signal(row.get("signal-strength")),
        speed_kbps=kbps,
        connected_s=_ros_seconds(row.get("uptime", "")),
    )


def _arp_device(row: Row, own: set[str], uplink: _Uplink, bridges: set[str]) -> Device | None:
    mac = _mac(row.get("mac-address"))
    iface = row.get("interface", "")
    if not mac or mac in own or _flag(row.get("invalid")) or _flag(row.get("disabled")):
        return None
    if row.get("address") in uplink.gateways:
        return None
    # the uplink's own port holds only the provider's side; a bridge may be both the uplink
    # (a router used as an access point) and the LAN
    if iface in uplink.interfaces and iface not in bridges:
        return None
    return Device(
        mac=mac,
        ip=_first_ipv4(row.get("address")),
        interface="lan",
        online=row.get("status", "") not in ("failed", "incomplete"),
    )


def _merge_lease(by_mac: dict[str, Device], row: Row, own: set[str]) -> None:
    mac = _mac(row.get("active-mac-address")) or _mac(row.get("mac-address"))
    if not mac or mac in own or row.get("status") != "bound":
        return  # a static lease nobody holds is a reservation, not a device
    ip = _first_ipv4(row.get("active-address")) or _first_ipv4(row.get("address"))
    dev = by_mac.setdefault(mac, Device(mac=mac, ip=ip))
    dev.ip = ip or dev.ip  # the bound lease is current; an ARP entry may be stale
    dev.hostname = row.get("host-name") or row.get("comment") or dev.hostname
    dev.lease_expires = _expires_at(row.get("expires-after")) or dev.lease_expires


def _merge_station(by_mac: dict[str, Device], sta: Device) -> None:
    existing = by_mac.get(sta.mac)
    if existing is None:
        by_mac[sta.mac] = sta
        return
    existing.interface, existing.band, existing.rssi_dbm = "wifi", sta.band, sta.rssi_dbm
    existing.speed_kbps, existing.connected_s = sta.speed_kbps, sta.connected_s
    existing.online = True
    existing.hostname = existing.hostname or sta.hostname
    existing.ip = existing.ip or sta.ip


# ── helpers ──────────────────────────────────────────────────────────────────
def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


class _Refused(RouterError):
    """The router answered a request with an HTTP error: ``status`` is the code (the transport
    keeps it only inside its message, and the 403 text here replaces that message)."""

    def __init__(self, what: str, why: str, how: str, status: int | None) -> None:
        super().__init__(what, why, how)
        self.status = status


@dataclass
class _Uplink:
    gateways: set[str] = field(default_factory=set)
    interfaces: set[str] = field(default_factory=set)
    routes: list[tuple[str | None, str | None]] = field(default_factory=list)  # best first

    def note(self, gateway: str | None, interface: str | None, route: bool = False) -> None:
        if gateway and is_ipv4(gateway):
            self.gateways.add(gateway)
        if interface:
            self.interfaces.add(interface)
        if route:
            self.routes.append(
                (gateway if gateway and is_ipv4(gateway) else None, interface or None)
            )


def _status_of(exc: RouterError) -> int | None:
    """The HTTP status the transport put into its error text."""
    found = _STATUS.search(exc.what)
    return int(found.group(1)) if found else None


def _translate(exc: RouterError, base: str) -> RouterCliError:
    code = _status_of(exc)
    if code == 401:
        return NotLoggedInError(
            what="RouterOS rejected the login",
            why=(
                "wrong user or password, the user's group has no rest-api policy, or the "
                "user's `address` does not allow this machine"
            ),
            how=f"check them, then `router login --driver mikrotik --host {base}`",
        )
    if code == 403:
        plain = base.startswith("http://")
        return _Refused(
            what="the router refused the REST request (HTTP 403)",
            why=(
                "REST is switched off on this protocol (`/ip/service/webserver` rest-plain=no or "
                "rest-secure=no), or something in front of the router denies this path"
            ),
            how=(
                f"use `--host https://{_bare(base)}`"
                if plain
                else "enable REST over HTTPS in /ip/service/webserver, or check the proxy"
            ),
            status=403,
        )
    return _Refused(exc.what, exc.why, exc.how, code)


def _bare(base: str) -> str:
    return base.split("://", 1)[-1].rstrip("/")


def _flag(value: str | None) -> bool:
    return (value or "").lower() in ("true", "yes")


def _int(value: str | None) -> int | None:
    return int(value) if value and value.isascii() and value.isdigit() else None


def _mac(value: str | None) -> str | None:
    if value and is_mac(value):
        mac = normalize_mac(value)
        return None if mac == "00:00:00:00:00:00" else mac
    return None


def _first_ipv4(value: str | None) -> str | None:
    """An address from a field that may hold ``10.0.0.5``, ``10.0.0.5/24`` or a pool name."""
    head = (value or "").split("/")[0].strip()
    return head if is_ipv4(head) and head != "0.0.0.0" else None


def _id_of(row: Row) -> str | None:
    """The record id, only when it is the ``*1A`` shape (it goes into a request path)."""
    ident = row.get(".id", "")
    return ident if _ID.fullmatch(ident) else None


def _mask(prefix: str) -> str | None:
    """The netmask of a prefix length as the router wrote it; None for anything else."""
    if not (prefix.isascii() and prefix.isdigit() and int(prefix) <= 32):
        return None
    return str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix)}").netmask)


_SECRET_KEY = re.compile(r"pass|secret|key|psk|token|community|(?:^|-)pin(?:$|-)", re.I)
# fields that hold code a router runs (scripts, scheduler and netwatch hooks, PPP and DHCP
# events): they embed passwords whatever the menu is called
_CODE_KEY = re.compile(r"source|script|on-event|on-up|on-down|[a-z-]+-script", re.I)
# a secret in a field with an ordinary name, by menu
_SECRET_FIELDS = {
    "snmp/community": {"name"},
    "container/envs": {"value"},
    "system/script/environment": {"value"},
}


def _resolve(path: str) -> tuple[str, str]:
    """(the path to request, the lower-case menu it names) for what a user typed. Only a plain
    ``a/b/c`` path (with or without ``/rest`` in front, a query after it) is accepted."""
    base, question, query = path.strip().partition("?")
    parts = base.strip("/").split("/") if base.strip("/") else []
    if parts[:1] == ["rest"]:
        parts = parts[1:]
    if any(not p or p in (".", "..") or "%" in p or "\\" in p for p in parts):
        raise UsageError(
            what=f"{path!r} is not a plain REST path",
            why="empty or dot segments and percent escapes would make the request name a "
            "different menu than the one that is checked for secrets",
            how="write the menu as `ip/dhcp-client`",
        )
    return "/".join([REST, *parts]) + question + query, "/".join(parts).lower()


def _path_fields(menu: str) -> frozenset[str]:
    """The fields of ``menu`` (and of the menus below it) that hold a secret under a plain name."""
    return frozenset(
        field
        for known, fields in _SECRET_FIELDS.items()
        if menu == known or menu.startswith(known + "/")
        for field in fields
    )


def _shape_fields(record: dict[str, Any]) -> set[str]:
    """Fields that hold a secret under a plain name, told by what the record looks like."""
    fields = set()
    if "read-access" in record and "write-access" in record:
        fields.add("name")  # an SNMP community is named by its secret
    if "key" in record and "value" in record:
        fields.add("value")  # an environment variable of a container
    return fields


def _redacted(value: Any, extra: frozenset[str] | set[str]) -> Any:
    if isinstance(value, dict):
        named = {*extra, *_shape_fields(value)}
        return {
            k: (
                REDACTED
                if _SECRET_KEY.search(str(k)) or _CODE_KEY.fullmatch(str(k)) or k in named
                else _redacted(v, extra)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redacted(v, extra) for v in value]
    return value


def _expires_at(text: str | None) -> str | None:
    """RouterOS's time left (``9m46s``) as the local timestamp the other drivers report."""
    left = _ros_seconds(text or "")
    if not left:
        return None
    try:
        return datetime.fromtimestamp(time.time() + left).strftime("%Y-%m-%dT%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return None  # a time beyond the calendar ("1000000w") is no expiry we can show


def _ros_seconds(text: str) -> int | None:
    """RouterOS time (``1w2d3h4m5s``, ``1d00:00:05``) in whole seconds; None when not a time."""
    text = text.strip()
    clock = _CLOCK_TIME.fullmatch(text)
    if clock:
        days, h, m, s = clock.groups()
        return int(days or 0) * 86400 + int(h) * 3600 + int(m) * 60 + int(s)
    tokens = _TIME_TOKEN.findall(text)
    if not tokens or "".join(n + u for n, u in tokens) != text:
        return None
    return sum(int(n) * _SECONDS.get(u, 0) for n, u in tokens)


def _signal(value: str | None) -> int | None:
    found = _SIGNAL.match(value or "")
    return int(found.group(0)) if found else None


def _band(text: str) -> str | None:
    text = text.lower()
    for prefix, label in (("2ghz", "2.4GHz"), ("5ghz", "5GHz"), ("6ghz", "6GHz")):
        if text.startswith(prefix):
            return label
    return None


def _band_of_frequency(value: str | None) -> str | None:
    freq = _int(value)
    if freq is None:
        return None
    return "6GHz" if freq >= 5925 else "5GHz" if freq >= 4900 else "2.4GHz"


def _uplink_address(
    addresses: list[Row], iface: str | None, gateway: str | None
) -> tuple[str, str | None] | None:
    """(address, netmask) the router has on the uplink ``iface``. With a gateway, the address
    whose network holds it; an address whose prefix cannot be read is taken only when it is the
    one address there is. With no gateway (a tunnel), only a lone address is taken: a guess
    between several could be a modem's management address."""
    if not iface:
        return None
    found: list[tuple[str, str, bool | None]] = []  # (address, prefix, gateway on-link?)
    for row in addresses:
        if _flag(row.get("disabled")) or _flag(row.get("invalid")):
            continue
        if iface not in (row.get("actual-interface"), row.get("interface")):
            continue
        ip, _, prefix = row.get("address", "").partition("/")
        if is_ipv4(ip):
            found.append((ip, prefix, _on_link(row, ip, prefix, gateway)))
    for ip, prefix, on_link in found:
        if on_link:
            return ip, _mask(prefix)
    if len(found) == 1 and found[0][2] is None:
        return found[0][0], _mask(found[0][1])
    return None


def _on_link(row: Row, ip: str, prefix: str, gateway: str | None) -> bool | None:
    """Whether ``gateway`` is reachable directly from this address; None when it cannot be told
    (no gateway, or a prefix that is not a length)."""
    if not gateway:
        return None
    if row.get("network") == gateway:  # a point-to-point address names the far end
        return True
    if _mask(prefix) is None:
        return None
    return ipaddress.ip_address(gateway) in ipaddress.ip_interface(f"{ip}/{prefix}").network


def _lan_address(addresses: list[Row], avoid: set[str]) -> tuple[str, str] | None:
    """(address, interface) of the first usable static private address: the LAN. A dynamic one
    is an uplink's DHCP lease (it may be private behind another router)."""
    for row in addresses:
        if _flag(row.get("disabled")) or _flag(row.get("invalid")) or _flag(row.get("dynamic")):
            continue
        ip = _first_ipv4(row.get("address"))
        iface = row.get("actual-interface") or row.get("interface", "")
        if ip and ipaddress.IPv4Address(ip).is_private and iface not in avoid:
            return ip, iface
    return None
