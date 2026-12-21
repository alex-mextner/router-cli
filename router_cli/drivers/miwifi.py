"""miwifi — Xiaomi / Redmi routers and mesh systems through their local LuCI JSON API.

A Xiaomi mesh in access-point (bridge) mode still knows every Wi-Fi client: which node and
band it is on, its signal, and per-device traffic counters. None of that reaches the main
router (to the gateway, bridged Wi-Fi clients look like LAN clients), so this driver is the
only source of per-client Wi-Fi topology and traffic on such a network.

PROTOCOL (read-only here)
    ``GET  /cgi-bin/luci/api/xqsystem/init_info``  public: model, hardware, ``wifi_ap`` (1 =
                                                   AP/bridge mode), ``newEncryptMode``
    ``POST /cgi-bin/luci/api/xqsystem/login``      ``username=admin&logtype=2&nonce=N&
                                                   password=H(N + H(pw + KEY))`` -> ``token``
                                                   (H = SHA-256 when newEncryptMode=1, else SHA-1)
    ``GET  /cgi-bin/luci/;stok=T/api/xqsystem/device_list``   the richest client list: mac,
                                                   ip, name / origin_name, ``parent`` (MAC of
                                                   the satellite the client is on; "" = this
                                                   node), ``port`` (0 wired, 1 2.4 GHz, 2 5
                                                   GHz), ``type`` ("line" | "wifi" | "ap" = on
                                                   a satellite), ``statistics``: upload /
                                                   download totals (bytes), upspeed / downspeed
                                                   (B/s), ``online`` (seconds connected)
    ``GET  /cgi-bin/luci/;stok=T/api/misystem/devicelist``   the same clients, older shape:
                                                   ``type`` 0/1/2 (wired / 2.4 / 5), rates
                                                   but no totals (fallback)
    ``GET  /cgi-bin/luci/;stok=T/api/misystem/status``       ``hardware.mac``: this node's
                                                   LAN MAC; ``upTime``: seconds since this node
                                                   booted, a decimal string ("8220952.27", what
                                                   ``status`` and ``uptime_s`` report); ``dev``:
                                                   totals for some clients
    ``GET  /cgi-bin/luci/;stok=T/api/xqnetwork/wifi_connect_devices``   the stations
                                                   associated to THIS node's radios: mac,
                                                   ``wifiIndex`` (1 2.4 GHz, 2 5 GHz) and
                                                   ``signal`` (see SIGNAL)
    ``GET  /cgi-bin/luci/api/misystem/topo_graph``  public on current firmware: every node
                                                   (``ip``, ``name``, ``locale`` = the
                                                   placement set in the app, ``hardware``,
                                                   ``mode``; satellites under ``leafs`` with
                                                   ``link_type`` wired/wireless, ``onlines``)
    ``GET  /cgi-bin/luci/;stok=T/web/logout``      ends the session (kind="logout"; answers
                                                   with a redirect to the login page)

MESH
    Only the root node (``mode`` 2 in topo_graph, netmode 2) keeps the client list with IPs,
    names and traffic; a satellite (mode 1, netmode 3) answers ``device_list`` with bare MACs
    and ``status.dev`` empty. Every node answers ``wifi_connect_devices`` for its own radios,
    and that list is longer than the root's client list (clients it has no IP for), so a
    complete picture asks every node and merges by MAC (``merge_clients``). The admin password
    is shared across the mesh.

SIGNAL
    ``signal`` is not dBm: it is a positive number (about 40..150), which the web UI only
    buckets (> 30 "Good"). It reads as twice the SNR over a -95 dBm noise floor: a station
    that measured the node at -54 dBm (average) was reported as 84 -> 84 / 2 - 95 = -53.
    ``rssi`` is that estimate; the raw value is kept as ``signal``.

    Verified against firmware 1.0.148 (RD28 "Mesh System AX3000 NE", root + one wired
    satellite); fixtures under tests/fixtures/miwifi are those answers, anonymised. No
    endpoint reports the link rate (PHY speed) of a client.

    Current firmware answers everything but ``init_info`` on plain HTTP with a redirect to
    HTTPS (self-signed certificate); ``HttpTransport`` follows it. Over IPv6 link-local the
    node's nginx wants ``Host: localhost`` (``HttpTransport(host_header=...)``).

MESH HEALTH (``mesh_health``, ``router mesh``)
    Two answers need no token and are enough to say whether a node is there and what it is.
    Seen on firmware 1.0.180 (RD28 satellite, wired backhaul, root dead), 2026-12:

    ``init_info``   ``model`` / ``hardware`` / ``displayName`` / ``romversion``; ``routername``
                    (the name shown in the Xiaomi app); ``bdregion`` / ``server`` /
                    ``countrycode``; ``inited`` (0 = the setup wizard never finished: factory
                    defaults); ``wifi_ap`` (1 = access-point / bridge mode, reported by every
                    node of a bridged mesh; 0 is read as router mode, never captured);
                    ``connect`` (the node's own internet check: 0 on every bridged node, so
                    only meaningful in router mode); ``child_router`` ("1" a satellite; the
                    satellite above said "0"); ``mesh_nodes`` (a key only a root carries).
                    Device identifiers (``routerId``, ``id``, ``imei``, ``miioDid``) come with
                    it and are never kept. No uptime and no LAN MAC are public.
    ``topo_graph``  the node's own view: ``mode`` (2 root, 3 satellite; a root's list of a
                    satellite says 1), ``ip``, ``name``, ``locale`` (its placement; "default"
                    = never set, or reset), ``ssid``, and on a root ``leafs`` (every satellite).
    An admin session (``mesh_health(login=True)``, the default; only with a password stored
    for that very node) adds: uptime and LAN MAC (``misystem/status``, captured), the network
    mode (``xqnetwork/get_netmode``), the node's own LAN address and its DHCP server
    (``xqnetwork/lan_info``, ``xqnetwork/lan_dhcp``; these three are documented by the firmware
    family, not captured on 1.0.180) and the node list where ``topo_graph`` is not public. The
    public answers stay the fallback. Everything else comes from the inventory
    (``known_mesh_nodes``) and the kernel's ARP table.

    A Xiaomi node in router mode runs NAT and a DHCP server on its own LAN, by default
    ``192.168.31.0/24`` with itself at ``192.168.31.1``: beside the real DHCP server it hands
    out a lease with no route to the internet. ``FACTORY_SUBNET`` is that default.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import json
import random
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from .._errors import NetworkError, NotLoggedInError, RouterCliError, RouterError, UsageError
from ..http import (
    HttpRequest,
    HttpTransport,
    Transport,
    is_lan_host,
    normalize_base,
    redact_url,
)
from ..mesh.admin import parse_admin
from ..mesh.findings import assess
from ..mesh.known import known_mesh_nodes
from ..mesh.model import (
    HOST_RE,
    AdminFacts,
    KnownNodes,
    MeshReport,
    Topology,
    addr,
    iso,
    parse_init_info,
    text,
)
from ..mesh.rows import NodeProbe, Row, build_rows, list_satellites
from ..models import Device, RouterInfo, Status, format_uptime, is_mac, normalize_mac
from .base import BaseDriver, Capability

if TYPE_CHECKING:
    from ..lan.sweep import Neighbor

# Not a secret: the fixed salt every Xiaomi router's web UI uses to hash the password before
# sending it (it ships in the firmware's public JavaScript and in open-source integrations).
KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"  # gitleaks:allow
INIT_INFO = "/cgi-bin/luci/api/xqsystem/init_info"
TOPO_GRAPH = "/cgi-bin/luci/api/misystem/topo_graph"
LOGIN = "/cgi-bin/luci/api/xqsystem/login"
# devicelist ``type`` / device_list ``port`` / wifi_connect_devices ``wifiIndex`` -> band
BANDS = {0: None, 1: "2.4", 2: "5", 3: "2.4", 6: "5", 7: "6"}
WIFI_INDEX_BANDS = {1: "2.4", 2: "5", 3: "2.4"}
NOISE_FLOOR_DBM = -95


@dataclass
class MiClient:
    """One client as the Xiaomi router sees it (all optional except mac)."""

    mac: str
    ip: str | None = None
    name: str | None = None
    connection: str = "unknown"  # wired | wifi | unknown
    band: str | None = None  # "2.4" | "5" | "6"
    guest: bool = False
    via: str | None = None  # LAN MAC of the mesh node the client hangs off
    rssi: int | None = None  # dBm, estimated from ``signal``
    signal: int | None = None  # the firmware's raw station signal (not dBm, see SIGNAL)
    online: bool = True
    is_ap: bool = False
    connected_s: int | None = None  # seconds since the client (re)connected
    rx_bytes: int | None = None  # received BY the client (router "download")
    tx_bytes: int | None = None
    rx_rate: float | None = None  # bytes/s
    tx_rate: float | None = None

    def to_json(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _mac(value: Any) -> str | None:
    text = str(value or "")
    return normalize_mac(text) if text and is_mac(text) else None


def _name(*values: Any) -> str | None:
    """The first real name: the firmware fills ``name`` with the MAC when it knows none."""
    for value in values:
        text = str(value or "").strip()
        if text and not is_mac(text):
            return text
    return None


def signal_to_dbm(signal: Any) -> int | None:
    """The firmware's station ``signal`` (twice the SNR) as an estimated RSSI in dBm."""
    value = _int(signal)
    if value is None or value <= 0:
        return None
    return max(-100, min(-10, round(value / 2) + NOISE_FLOOR_DBM))


def password_hash(password: str, nonce: str, sha256: bool) -> str:
    h = hashlib.sha256 if sha256 else hashlib.sha1
    # codeql[py/weak-sensitive-data-hashing]
    # Justified: this is not storing a password, it is the Xiaomi login protocol itself: the
    # router accepts only H(nonce + H(password + KEY)) with H = SHA-256 (or SHA-1 on old
    # firmware). The result goes over the LAN once and is never stored.
    return h((nonce + h((password + KEY).encode()).hexdigest()).encode()).hexdigest()


def make_nonce(device_mac: str | None = None) -> str:
    tail = ":".join(f"{random.randrange(256):02x}" for _ in range(3))
    mac = device_mac or f"02:00:00:{tail}"
    return f"0_{mac}_{int(time.time())}_{random.randint(0, 9999)}"


def _items(payload: dict[str, Any] | None, key: str) -> list[dict[str, Any]]:
    raw = (payload or {}).get(key)
    return [x for x in raw if isinstance(x, dict)] if isinstance(raw, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _set_traffic(c: MiClient, stats: dict[str, Any]) -> None:
    """``upload``/``download`` are from the client's side of the router: the client's
    upload is what it sent (tx)."""
    for attr, key in (
        ("rx_bytes", "download"),
        ("tx_bytes", "upload"),
        ("rx_rate", "downspeed"),
        ("tx_rate", "upspeed"),
    ):
        value = _int(stats.get(key))
        if value is not None:
            setattr(c, attr, value)


def self_mac_of(status: dict[str, Any] | None) -> str | None:
    """This node's LAN MAC, from ``misystem/status`` (``hardware.mac``)."""
    hardware = (status or {}).get("hardware")
    return _mac(hardware.get("mac")) if isinstance(hardware, dict) else None


def uptime_of(status: dict[str, Any] | None) -> int | None:
    """Seconds since the node booted, from ``misystem/status`` (``upTime``, a decimal string
    such as "8220952.27"); None when the answer has none."""
    seconds = _int((status or {}).get("upTime"))
    return seconds if seconds is not None and seconds >= 0 else None


def parse_clients(
    devicelist: dict[str, Any] | None,
    status: dict[str, Any] | None = None,
    wifi: dict[str, Any] | None = None,
    self_mac: str | None = None,
    device_list: dict[str, Any] | None = None,
) -> list[MiClient]:
    """One node's view, merged by MAC: ``xqsystem/device_list`` (preferred) or
    ``misystem/devicelist`` (names, IPs, node, band, connected time, traffic), ``status.dev``
    (traffic, where the list had none) and ``wifi_connect_devices`` (who is on this node's
    radios, band, signal)."""
    self_mac = self_mac or self_mac_of(status)
    clients: dict[str, MiClient] = {}
    rich = [x for x in _items(device_list, "list") if "ip" in x or "statistics" in x]
    for item in rich:
        mac = _mac(item.get("mac"))
        if not mac:
            continue
        port = _int(item.get("port"))
        kind = str(item.get("type") or "")
        stats = _dict(item.get("statistics"))
        wired = kind == "line" or (port == 0 and kind not in ("wifi", "ap"))
        wifi_client = not wired and (kind in ("wifi", "ap") or bool(port))
        c = clients[mac] = MiClient(
            mac=mac,
            ip=str(item.get("ip") or "") or None,
            name=_name(item.get("name"), item.get("origin_name"), item.get("hostname")),
            connection="wired" if wired else "wifi" if wifi_client else "unknown",
            band=BANDS.get(port) if wifi_client and port is not None else None,
            guest=port == 3,
            via=_mac(item.get("parent")) or self_mac,
            online=str(item.get("online", "1")) not in ("0", "false", "False"),
            is_ap=str(item.get("isap", "0")) not in ("0", "", "None", "False"),
            connected_s=_int(stats.get("online")),
        )
        _set_traffic(c, stats)
    for item in [] if rich else _items(devicelist, "list"):
        mac = _mac(item.get("mac"))
        if not mac:
            continue
        ctype = _int(item.get("type"))
        ip = None
        for entry in _items(item, "ip"):
            if entry.get("ip"):
                ip = str(entry["ip"])
                break
        stats = _dict(item.get("statistics"))
        c = clients[mac] = MiClient(
            mac=mac,
            ip=ip,
            name=_name(item.get("name"), item.get("oname")),
            connection="wired" if ctype == 0 else "wifi" if ctype in BANDS else "unknown",
            band=BANDS.get(ctype) if ctype is not None else None,
            guest=ctype == 3,
            via=_mac(item.get("parent")) or self_mac,
            online=str(item.get("online", "1")) not in ("0", "false", "False"),
            is_ap=str(item.get("isap", "0")) not in ("0", "", "None", "False"),
            connected_s=_int(stats.get("online")),
        )
        _set_traffic(c, stats)
    for item in _items(status, "dev"):
        mac = _mac(item.get("mac"))
        if not mac:
            continue
        c = clients.setdefault(mac, MiClient(mac=mac, via=self_mac))
        c.name = c.name or _name(item.get("devname"))
        if c.rx_bytes is None:
            _set_traffic(c, item)
        if c.connected_s is None:
            c.connected_s = _int(item.get("online"))
    for item in _items(wifi, "list"):
        mac = _mac(item.get("mac"))
        if not mac:
            continue
        c = clients.setdefault(mac, MiClient(mac=mac))
        c.connection = "wifi"
        c.via = self_mac or c.via  # associated to this node's radio, whatever the list said
        index = _int(item.get("wifiIndex"))
        c.band = WIFI_INDEX_BANDS.get(index or 0) or c.band
        c.guest = c.guest or index == 3
        raw = _int(item.get("signal"))
        if raw is not None and raw < 0:  # some firmware reports dBm directly
            c.rssi = raw
        elif raw:
            c.signal = raw
            c.rssi = signal_to_dbm(raw)
    return sorted(clients.values(), key=lambda c: c.mac)


def merge_clients(views: list[list[MiClient]]) -> list[MiClient]:
    """Every node's view in one list. A node that has the client on its own radio (it
    reported a signal) decides node, band and signal; other fields fill in from any view."""
    merged: dict[str, MiClient] = {}
    for view in views:
        for c in view:
            have = merged.get(c.mac)
            if have is None:
                merged[c.mac] = MiClient(**c.to_json())
                continue
            radio = c.rssi is not None and have.rssi is None
            for key, value in c.to_json().items():
                if key in ("via", "band", "rssi", "signal", "connection") and radio:
                    if value is not None:
                        setattr(have, key, value)
                elif getattr(have, key) is None and value is not None:
                    setattr(have, key, value)
            if have.connection == "unknown":
                have.connection = c.connection
            have.guest = have.guest or c.guest
            have.is_ap = have.is_ap or c.is_ap
    return sorted(merged.values(), key=lambda c: c.mac)


def _mesh_node(node: Any, root: bool) -> dict[str, Any] | None:
    """One node of a ``topo_graph``, or None when it names neither a MAC nor an address."""
    if not isinstance(node, dict):
        return None
    mac = _mac(node.get("mac") or node.get("macaddr"))
    ip = str(node.get("ip") or "") or None
    if not (mac or ip):
        return None
    return {
        "mac": mac,
        "ip": ip,
        "name": (str(node.get("name") or "").strip() or None),
        "locale": (str(node.get("locale") or "").strip() or None),
        "hardware": node.get("hardware"),
        "root": root,
        "mode": _int(node.get("mode")),
        "link_type": node.get("link_type"),
        "clients": _int(node.get("onlines")),
    }


def parse_mesh_nodes(topo: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Every node of ``topo_graph``, root first: ``{mac, ip, name, locale, hardware, root,
    mode, link_type, clients}``. ``locale`` is the placement the user picked in the Mi Home /
    Xiaomi WiFi app ("Bedroom", "Living room"); ``name`` the router name; ``mac`` is often
    absent (the graph identifies nodes by address), ``link_type`` is the satellite's
    backhaul ("wired" / "wireless")."""
    out: list[dict[str, Any]] = []

    def walk(node: Any, root: bool) -> None:
        summary = _mesh_node(node, root)
        if summary is not None:
            out.append(summary)
        if isinstance(node, dict):
            for child in node.get("leafs") or node.get("nodes") or []:
                walk(child, False)

    walk((topo or {}).get("graph"), True)
    return out


WRONG_PASSWORD_CODE = 401  # the login answer for a password that is not the node's


class PasswordRejected(NotLoggedInError):
    """The node answered the login with its wrong-password code: the password was tried and is
    not this node's (any other refusal, a lock or a rate limit, is a plain ``NotLoggedInError``)."""


class MiWiFi(BaseDriver):
    name: ClassVar[str] = "miwifi"
    title: ClassVar[str] = "Xiaomi MiWiFi router / mesh (local LuCI JSON API)"
    vendor: ClassVar[str] = "Xiaomi"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {Capability.STATUS, Capability.DEVICES, Capability.LOGIN}
    )
    access_point: ClassVar[bool] = True
    notes: ClassVar[list[str]] = [
        "read-only: Wi-Fi clients, mesh node, band, signal, per-client traffic",
        "login: `router login --driver miwifi --host <node> --no-default` (user admin)",
        "on a mesh the root node has IPs/names/traffic; each node has its own radios' "
        "stations: `router discover` asks every node (same admin password)",
        "rssi is estimated from the firmware's signal figure (not reported in dBm)",
        "`router mesh`: every node's model, ROM, mode (router / access point), root or "
        "satellite and whether it answers, from public answers only (no login)",
    ]

    def __init__(
        self,
        transport: Transport,
        credentials: Any = None,
        *,
        init_info: dict[str, Any] | None = None,
    ) -> None:
        """``init_info``: the node's public answer, when the caller already has it (saves
        the second GET a login makes)."""
        super().__init__(transport, credentials)
        self._token: str | None = None
        self._init: dict[str, Any] | None = init_info
        self.lan_mac: str | None = None  # this node's LAN MAC, once ``clients`` ran

    # ── session ──────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        try:
            data = json.loads(transport.get(INIT_INFO))
        except (RouterCliError, ValueError):
            return None
        if isinstance(data, dict) and str(data.get("model", "")).startswith("xiaomi.router"):
            return str(data.get("displayName") or data.get("hardware") or data["model"])
        return None

    def init_info(self) -> dict[str, Any]:
        if self._init is None:
            try:
                data = json.loads(self.transport.get(INIT_INFO))
            except ValueError as exc:
                raise RouterError(what="init_info is not JSON", why=str(exc), how="") from exc
            self._init = data if isinstance(data, dict) else {}
        return self._init

    def login(self, user: str, password: str) -> None:
        info = self.init_info()
        nonce = make_nonce()
        hashed = password_hash(password, nonce, sha256=str(info.get("newEncryptMode")) == "1")
        request = HttpRequest(
            "POST",
            LOGIN,
            kind="login",
            fields=(
                ("username", user or "admin"),
                ("password", hashed),
                ("logtype", "2"),
                ("nonce", nonce),
            ),
            secret_fields=frozenset({"password"}),
            replay_on_upgrade=True,
        )
        try:
            reply = json.loads(self.transport.send(request))
        except (ValueError, RouterError) as exc:
            raise NotLoggedInError(
                what="the Xiaomi router rejected the login",
                why=str(getattr(exc, "what", exc)),
                how="check the admin password (the one for the router's web page)",
            ) from exc
        token = reply.get("token") if isinstance(reply, dict) else None
        if isinstance(reply, dict) and reply.get("code") in (
            WRONG_PASSWORD_CODE,
            str(WRONG_PASSWORD_CODE),
        ):
            raise PasswordRejected(
                what="the Xiaomi router rejected the login",
                why=f"code {WRONG_PASSWORD_CODE}",
                how="check the admin password (the one for the router's web page)",
            )
        if not token or reply.get("code") not in (0, "0"):
            raise NotLoggedInError(
                what="the Xiaomi router rejected the login",
                why=f"code {reply.get('code') if isinstance(reply, dict) else '?'}",
                how="check the admin password (the one for the router's web page)",
            )
        self._token = str(token)

    def session_active(self) -> bool:
        return self._token is not None

    def end_session(self) -> bool:
        if not self._token:
            return False
        try:
            self.transport.send(
                HttpRequest("GET", f"/cgi-bin/luci/;stok={self._token}/web/logout", kind="logout")
            )
        except RouterCliError:
            return False
        finally:
            self._token = None
        return True

    def _ensure_login(self) -> str:
        if self._token:
            return self._token
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no Xiaomi router credentials stored",
                why="the client list needs an admin session",
                how=f"run `router login --driver miwifi --host {self.bare_host} --no-default`",
            )
        self.login(*creds)
        assert self._token is not None
        return self._token

    def api(self, path: str) -> dict[str, Any]:
        """GET ``/api/<path>`` with the session token (re-login once if it expired)."""
        for attempt in (0, 1):
            token = self._ensure_login()
            try:
                text = self.transport.get(f"/cgi-bin/luci/;stok={token}/api/{path}")
            except RouterError as exc:
                raise RouterError(
                    what=redact_url(exc.what), why=redact_url(exc.why), how=exc.how
                ) from None
            try:
                data = json.loads(text)
            except ValueError as exc:
                raise RouterError(what=f"api/{path} is not JSON", why=text[:80], how="") from exc
            if isinstance(data, dict) and data.get("code") in (401, "401") and attempt == 0:
                self._token = None
                continue
            if not isinstance(data, dict):
                raise RouterError(what=f"unexpected api/{path} answer", why=text[:80], how="")
            return data
        raise NotLoggedInError(what="the Xiaomi router keeps refusing the session", why="", how="")

    def _optional(self, path: str) -> dict[str, Any] | None:
        try:
            return self.api(path)
        except NotLoggedInError:
            raise
        except RouterCliError:
            return None

    # ── reads ────────────────────────────────────────────────────────────────
    def _router_info(self, lan_mac: str | None) -> RouterInfo:
        data = self.init_info()
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=str(data.get("displayName") or data.get("hardware") or ""),
            vendor="Xiaomi",
            firmware=str(data.get("romversion") or ""),
            hardware=str(data.get("hardware") or ""),
            macs=[lan_mac] if lan_mac else [],
        )

    def info(self) -> RouterInfo:
        """The public answer (model, ROM) and, when the admin session works, the node's LAN
        MAC (``misystem/status``): the identity ``router login`` stores the login under."""
        lan_mac = None
        with contextlib.suppress(RouterCliError):
            lan_mac = self_mac_of(self.api("misystem/status"))
        return self._router_info(lan_mac)

    def uptime_s(self) -> int | None:
        return uptime_of(self.api("misystem/status"))

    def status(self) -> Status:
        """The public answer (model, ROM) and, behind the admin login, the node's uptime."""
        raw = self.api("misystem/status")
        uptime = uptime_of(raw)
        return Status(
            router=self._router_info(self_mac_of(raw)),
            uptime_s=uptime,
            uptime_text=format_uptime(uptime) if uptime is not None else None,
            extra={"lan_mac": self_mac_of(raw)},
        )

    def clients(self) -> list[MiClient]:
        """This node's view (on a mesh, ``merge_clients`` joins every node's). Three reads;
        ``misystem/devicelist`` too when ``xqsystem/device_list`` has no client details."""
        status = self.api("misystem/status")
        self.lan_mac = self_mac_of(status)
        device_list = self._optional("xqsystem/device_list")
        wifi = self._optional("xqnetwork/wifi_connect_devices")
        rich = any(
            isinstance(x, dict) and ("ip" in x or "statistics" in x)
            for x in (device_list or {}).get("list") or []
        )
        devicelist = None if rich else self._optional("misystem/devicelist")
        return parse_clients(devicelist, status, wifi, device_list=device_list)

    def topo_graph(self) -> dict[str, Any] | None:
        """``misystem/topo_graph`` — public on current firmware (no token), else with one."""
        try:
            data = json.loads(self.transport.get(TOPO_GRAPH))
        except (RouterCliError, ValueError):
            data = None
        if isinstance(data, dict) and isinstance(data.get("graph"), dict):
            return data
        if self.credentials is None:
            return None
        return self._optional("misystem/topo_graph")

    def mesh_nodes(self) -> list[dict[str, Any]]:
        return parse_mesh_nodes(self.topo_graph())

    def devices(self) -> list[Device]:
        out = []
        for c in self.clients():
            if not c.online:
                continue
            out.append(
                Device(
                    mac=c.mac,
                    ip=c.ip,
                    hostname=c.name,
                    interface="wifi" if c.connection == "wifi" else "lan",
                    band=f"{c.band}GHz" if c.band else None,
                    rssi_dbm=c.rssi,
                    connected_s=c.connected_s,
                )
            )
        return out


# ── mesh health ──────────────────────────────────────────────────────────────
# ``router mesh`` and ``router diagnose`` ask one question of a Xiaomi network: is every node
# there, and is each doing a mesh node's job? Both call ``mesh_health``. The analysis (rows,
# decisions, findings) is the pure package ``router_cli.mesh``; what is here is the I/O around
# it: ``_probe`` (public GETs, plus one admin session when asked) and the kernel's ARP table.

MAX_TOPOLOGY_PROBES = 8  # satellites a root names that nobody asked about

TransportFactory = Callable[[str, float], Transport]
NeighborTable = Callable[[], Mapping[str, "Neighbor"]]


def parse_topology(topo: Any) -> Topology | None:
    graph = topo.get("graph") if isinstance(topo, dict) else None
    if not isinstance(graph, dict) or not graph:
        return None
    raw = graph.get("leafs") or graph.get("nodes")
    leafs = [s for s in (_mesh_node(c, False) for c in raw) if s] if isinstance(raw, list) else []
    return Topology(
        ip=text(graph.get("ip")),
        name=text(graph.get("name")),
        placement=text(graph.get("locale")),
        ssid=text(graph.get("ssid")),
        mode=_int(graph.get("mode")),
        clients=_int(graph.get("onlines")),
        leafs=leafs,
    )


def _http_transport(host: str, timeout: float) -> Transport:
    return HttpTransport(normalize_base(host), timeout=timeout)


def _kernel_neighbors() -> Mapping[str, Neighbor]:
    from ..lan import sweep

    return sweep.neighbors()


def _host_key(host: str) -> str:
    """'http://192.168.0.20/' -> '192.168.0.20'."""
    return host.strip().split("://", 1)[-1].rstrip("/")


def _init_info_url(host: str) -> str:
    return f"http://{host}{INIT_INFO}"


def _on_stored_endpoint(entry: Any, base_url: str, host: str) -> bool:
    """Whether ``base_url`` (what the node's transport really talks to, after any redirect) is
    the scheme and port the stored login succeeded on: a password is only sent where it works,
    never to another service on the box or over a weaker scheme."""
    parts = urllib.parse.urlsplit(base_url)
    if parts.hostname != host:  # a redirect to another box is not the node whose login this is
        return False
    scheme = parts.scheme or "http"
    default = 443 if scheme == "https" else 80
    return (scheme, parts.port or default) == (
        entry.scheme or "http",
        entry.port or (443 if entry.scheme == "https" else 80),
    )


def _stored_credentials(host: str, transport: Transport) -> tuple[str, str] | None:
    """The password stored for the router answering at exactly this host (its MAC) as a Xiaomi
    login. A mesh shares one admin password, but a password stored for another node is never
    tried here."""
    from .. import credentials, routers

    try:
        entry = routers.entry_for_host(host)
    except RouterCliError:
        return None
    if entry is None or (entry.driver and entry.driver != "miwifi"):
        return None
    if not _on_stored_endpoint(entry, transport.base_url, host):
        return None
    user = entry.username or "admin"
    secret = credentials.password_for(entry.mac, "miwifi", user)
    return (user, secret) if secret else None


def _probe(host: str, make: TransportFactory, timeout: float, login: bool) -> NodeProbe:
    """Two public GETs (``init_info``; ``topo_graph`` once ``init_info`` proved a Xiaomi
    router) and, when asked and a password is stored for this very node, one admin session
    for the uptime and LAN MAC. A node that does not answer costs one request."""
    started = time.monotonic()
    out = NodeProbe(host=host, url=_init_info_url(host))
    transport = make(host, timeout)
    driver = MiWiFi(transport, None)
    try:
        raw = driver.init_info()
    except NetworkError as exc:
        out.error = exc.why or exc.what
    except RouterCliError as exc:
        out.state = "not-xiaomi"
        out.error = f"{exc.what} ({exc.why})" if exc.why else exc.what
    except http.client.HTTPException as exc:  # something that is not HTTP answered on port 80
        out.state = "not-xiaomi"
        out.error = f"not a usable HTTP answer ({type(exc).__name__}: {exc})"
    else:
        out.init = parse_init_info(raw)
        if out.init is None:
            out.state = "not-xiaomi"
            out.error = "answers HTTP, but init_info has no xiaomi.router model"
        else:
            out.state = "online"
            with contextlib.suppress(http.client.HTTPException):  # the topology is a bonus
                out.topo = parse_topology(driver.topo_graph())
            if login:
                _session(out, transport, raw, host)
    out.elapsed = time.monotonic() - started
    return out


def _session(out: NodeProbe, transport: Transport, raw: dict[str, Any], host: str) -> None:
    creds = _stored_credentials(host, transport)
    if creds is None:
        out.admin_state = "skipped"
        return
    pair: tuple[str, str] = creds
    session = MiWiFi(transport, lambda: pair, init_info=raw)
    try:
        status = session.api("misystem/status")
        out.lan_mac = self_mac_of(status)
        out.uptime_s = uptime_of(status)
        out.admin = _admin_facts(session)
        if out.topo is None:  # firmware that keeps the node list behind the token
            out.topo = parse_topology(session.topo_graph())
        out.admin_state = "read"
    except (RouterCliError, http.client.HTTPException) as exc:
        out.admin_state = "failed"
        out.notes.append(f"login failed: {getattr(exc, 'what', exc)}")
    finally:
        session.end_session()


def _admin_facts(session: MiWiFi) -> AdminFacts:
    """The admin-only answers that say how the node is set up: network mode, its own LAN
    address, its DHCP server. Each is optional: a firmware without one leaves its fact unknown."""
    return parse_admin(
        session._optional("xqnetwork/get_netmode"),
        session._optional("xqnetwork/lan_info"),
        session._optional("xqnetwork/lan_dhcp"),
    )


def _login_hints(probes: Mapping[str, NodeProbe]) -> list[str]:
    """One note per node that answered but has no stored login: what that left unread and
    the command that stores one."""
    return [
        f"no Xiaomi admin login is stored for {p.host}: its uptime, router / access-point "
        "setting and DHCP server were not read; store one with "
        f"`router login --driver miwifi --host {p.host} --no-default`"
        for p in probes.values()
        if p.state == "online" and p.admin_state == "skipped"
    ]


def _probe_all(
    hosts: Sequence[str],
    make: TransportFactory,
    timeout: float,
    login: bool,
    until: float,
) -> dict[str, NodeProbe]:
    """Probe every host at once; a host still silent at ``until`` (a monotonic time) is
    unreachable. Its thread is a daemon and is abandoned, not joined: it ends with its own
    socket timeout and must not hold the process at exit."""
    results: dict[str, NodeProbe] = {}
    failures: list[BaseException] = []
    lock = threading.Lock()

    def work(host: str) -> None:
        try:
            probe = _probe(host, make, timeout, login)
        except BaseException as exc:  # handed to the caller, which re-raises it
            with lock:
                failures.append(exc)
            return
        with lock:
            results[host] = probe

    threads = [threading.Thread(target=work, args=(h,), daemon=True) for h in hosts]
    for thread in threads:
        thread.start()
    allowed = max(0.0, until - time.monotonic())
    for thread in threads:
        thread.join(max(0.0, until - time.monotonic()))
    with lock:
        if failures:
            raise failures[0]
        done = dict(results)
    silent = f"no answer in {allowed:.1f} s (timed out)"
    return {h: done.get(h) or NodeProbe(host=h, url=_init_info_url(h), error=silent) for h in hosts}


def _targets(known: KnownNodes, hosts: Sequence[str]) -> tuple[list[str], dict[str, str]]:
    """The addresses to ask: every known node's, then the caller's (checked: they end up in a
    URL), and why each was asked (``basis_of``, for the caller's addresses)."""
    targets: list[str] = []
    for k in known.nodes:
        if k.ip and k.ip not in targets:
            targets.append(k.ip)
    basis_of: dict[str, str] = {}
    for host in hosts:
        key = _host_key(host)
        if not HOST_RE.match(key):
            raise UsageError(
                what=f"{host!r} is not a node address",
                why="expected an IPv4 address or a host name",
                how="e.g. `router mesh --node 192.168.0.20`",
            )
        if key not in targets:
            targets.append(key)
            basis_of[key] = "argument"
    return targets, basis_of


def _topology_targets(probes: Mapping[str, NodeProbe], basis_of: dict[str, str]) -> list[str]:
    """Satellites a reachable root lists that nobody asked about (LAN hosts, a bounded few)."""
    extra: list[str] = []
    for probe in probes.values():
        if probe.state != "online" or probe.topo is None:
            continue
        for leaf in probe.topo.leafs:  # only a root lists satellites
            ip = addr(leaf.get("ip"))
            if (
                ip
                and ip not in probes
                and ip not in extra
                and is_lan_host(ip)
                and len(extra) < MAX_TOPOLOGY_PROBES
            ):
                extra.append(ip)
                basis_of[ip] = "topology"
    return extra


def _addr_key(ip: str | None) -> tuple[int, int, str]:
    try:
        return (0, int(ipaddress.ip_address(ip or "")), "")
    except ValueError:
        return (1, 0, ip or "")


_ROLE_ORDER = {"root": 0, "child": 1, "unknown": 2}


def _row_order(row: Row) -> tuple[int, tuple[int, int, str], str]:
    n = row.node
    return (_ROLE_ORDER[n.role], _addr_key(n.ip), n.mac or "")


# ── the entry point ──────────────────────────────────────────────────────────
def mesh_health(
    *,
    hosts: Sequence[str] = (),
    known: KnownNodes | None = None,
    timeout: float = 4.0,
    budget: float | None = None,
    login: bool = True,
    now: float | None = None,
    transport: TransportFactory | None = None,
    neighbors: NeighborTable | None = None,
) -> MeshReport:
    """Every Xiaomi mesh node of this network: who answers, what each is, what is wrong.

    Read-only and bounded. The nodes are the ones ``known`` names (default: the local
    inventory and the stored Xiaomi logins, ``known_mesh_nodes``), the addresses in ``hosts``,
    and every satellite a reachable root lists. Each is asked in parallel for the two public
    answers (``init_info``, ``topo_graph``); ``timeout`` bounds one request and ``budget``
    (default ``timeout * 6 + 1`` seconds, ``timeout * 3 + 1`` without ``login``) the whole
    call, after which a silent node is reported unreachable.

    ``login`` (default True) opens one admin session per node that has a password stored for
    exactly that node (``router login --driver miwifi --host <node> --no-default``) and, besides
    the public answers, reads ``uptime_s`` and the LAN MAC (``misystem/status``), the node's
    network mode (``xqnetwork/get_netmode``), its own LAN address and DHCP server
    (``xqnetwork/lan_info``, ``xqnetwork/lan_dhcp``) and, where the topology is not public,
    its node list; then closes the session. The public facts stay the fallback: a node without
    a stored login keeps them and the report's ``notes`` say which command stores one.
    ``login=False`` never opens a session.

    ``now`` (epoch seconds), ``transport`` (``(host, timeout) -> Transport``) and
    ``neighbors`` (the ARP table: ``() -> {ip: Neighbor}``) default to the clock, HTTP and
    the kernel; tests and callers that already hold them pass their own.

    Returns a ``MeshReport`` (``router_cli.mesh.model``): ``.nodes`` (``MeshNode``, roots
    first) and ``.findings`` (``MeshFinding``: ``code``, ``severity`` critical|warning|info,
    ``title``, ``evidence``, ``confidence`` CONFIRMED|INFERRED, ``next_check``, ``nodes``; most
    urgent first). An unreachable node is a row with ``state="unreachable"`` and a finding,
    never an exception. A network with no Xiaomi node known returns an empty report.
    """
    t_now = time.time() if now is None else now
    inventory = known if known is not None else known_mesh_nodes(now=t_now)
    make = transport or _http_transport
    until = time.monotonic() + (budget if budget is not None else timeout * (6 if login else 3) + 1)
    targets, basis_of = _targets(inventory, hosts)
    probes = _probe_all(targets, make, timeout, login, until)
    probes.update(_probe_all(_topology_targets(probes, basis_of), make, timeout, login, until))
    # read after the probes: connecting to a dead address is what makes the kernel record it
    table = (neighbors or _kernel_neighbors)() if probes else {}
    rows = build_rows(inventory, probes, basis_of, table, t_now)
    list_satellites(rows)
    from ..config import default_gateway

    findings = assess(rows, inventory, default_gateway() or None, t_now)
    rows.sort(key=_row_order)
    return MeshReport(
        generated_at=iso(t_now),
        nodes=[row.node for row in rows],
        findings=findings,
        inventory_last_discover=inventory.last_discover,
        inventory_last_poll=inventory.last_poll,
        notes=[*inventory.notes, *_login_hints(probes)],
    )
