"""discover — sweep the LAN from this machine into the inventory. Never touches the router.

    router discover [--json] [--ha-config ~/homeassistant]

One run (about 10 seconds, meant for a 5-minute timer):

- ICMP echo to every address of the subnet (reply TTLs kept) and the kernel ARP table after
  it: who is here right now, with their MACs. Each run is a presence sample, so
  ``router inventory history`` has 5-minute resolution without polling the gateway.
- mDNS / DNS-SD (multicast + direct unicast questions, reverse lookups), SSDP + UPnP
  descriptions, NetBIOS names: what each device calls itself and what it is.
- Xiaomi mesh nodes: the public ``init_info`` (model, AP mode) of Xiaomi devices, and with
  stored credentials (``router login --driver miwifi --host <node> --no-default``) the
  Wi-Fi client list: node, band, signal and per-device traffic counters.
- Moonraker (Klipper 3D printers): ``/printer/info`` and ``/server/info``, once a day.
- Home Assistant's device registry (``--ha-config`` or ``ROUTER_CLI_HA_CONFIG``, read-only).
- A quick health check (one GET of ``/``) of every known web service of online devices.

The default gateway and its other interfaces get ARP/ping only: nothing here ever sends an
HTTP, SSDP-description, mDNS-unicast or NetBIOS request to them (a cable gateway's web
server can hang when polled).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import http.client
import ipaddress
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import credentials, fingerprint, ha_registry, routers
from .._errors import NotLoggedInError, RouterCliError
from .._vendor.netprint import MdnsService, Signals, SsdpDevice, classify
from ..config import db_path
from ..drivers.miwifi import (
    TOPO_GRAPH,
    MiClient,
    MiWiFi,
    PasswordRejected,
    merge_clients,
    parse_mesh_nodes,
)
from ..http import HttpTransport, is_lan_host, unverified_tls_context
from ..inventory import Inventory, Sighting, now_iso, to_epoch
from ..lan import mdns, netbios, netinfo, ssdp, sweep
from ..lan import world as _world
from ..models import is_mac, normalize_mac
from ..scan import DEFAULT_PORTS, check_service, fingerprint_only_ports, scan_hosts
from . import _common as C

NAME = "discover"
SUMMARY = "sweep the LAN from this host (ARP/ping, mDNS, SSDP, NetBIOS, Xiaomi mesh) — no router"

SETTLE_S = 8.5  # ARP needs DELAY (5 s) + PROBE retries to turn a stale entry into an answer
DAY = 86400


@contextmanager
def _lock() -> Iterator[bool]:
    try:
        import fcntl
    except ImportError:  # pragma: no cover - Windows
        yield True
        return
    path = db_path().parent / "discover.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _json_get(ip: str, port: int, path: str, timeout: float = 2.5) -> Any:
    conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        # codeql[py/partial-ssrf]
        # Justified: a fixed, read-only public API path on a LAN device the sweep just found.
        conn.request("GET", path, headers={"User-Agent": "router-cli discover"})
        response = conn.getresponse()
        if response.status != 200:
            return None
        return json.loads(response.read(256 * 1024).decode("utf-8", errors="replace"))
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()


def _stale(inv: Inventory, mac: str, source: str, max_age: int, now: int) -> bool:
    updated = inv.fact_updated(mac, source)
    try:
        return updated is None or now - to_epoch(updated) > max_age
    except ValueError:
        return True


def _https_json_get(
    host: str, path: str, host_header: str | None = None, timeout: float = 3.0
) -> Any:
    """GET JSON over HTTPS from a LAN device (self-signed certificate: not verified).
    ``host`` may be an IPv6 link-local address with its zone (``fe80::1%wlan0``)."""
    if not is_lan_host(host):
        return None
    ctx = unverified_tls_context()  # a LAN device: self-signed certificate
    conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
    headers = {"User-Agent": "router-cli discover"}
    if host_header:
        headers["Host"] = host_header
    try:
        # codeql[py/partial-ssrf]
        # Justified: a fixed, read-only public API path on a LAN mesh node the sweep found.
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            return None
        return json.loads(response.read(256 * 1024).decode("utf-8", errors="replace"))
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()


def link_local(mac: str, iface: str) -> str:
    """The EUI-64 IPv6 link-local address a device derives from its MAC (``fe80::...%if``):
    how to reach a node whose IPv4 address another device also answers for."""
    octets = [int(x, 16) for x in mac.split(":")]
    octets[0] ^= 0x02
    eui = [*octets[:3], 0xFF, 0xFE, *octets[3:]]
    groups = [f"{(eui[i] << 8) | eui[i + 1]:x}" for i in range(0, 8, 2)]
    return f"fe80::{':'.join(groups)}%{iface}"


def _miwifi_topo(host: str, via_link_local: bool = False) -> dict[str, Any] | None:
    """The public ``topo_graph`` of a Xiaomi mesh node: its own placement ("locale"), name,
    mode and, on the root, every satellite with its backhaul. Over IPv6 link-local the node's
    nginx wants a local Host header."""
    data = _https_json_get(host, TOPO_GRAPH, host_header="localhost" if via_link_local else None)
    if not isinstance(data, dict) or not isinstance(data.get("graph"), dict):
        return None
    return data


def _miwifi_info(ip: str) -> dict[str, Any] | None:
    data = _json_get(ip, 80, "/cgi-bin/luci/api/xqsystem/init_info")
    return _info_fact(data)


def _info_fact(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict) or not str(data.get("model", "")).startswith("xiaomi.router"):
        return None
    return {
        "model": data.get("model"),
        "hardware": data.get("hardware"),
        "display_name": data.get("displayName"),
        "wifi_ap": str(data.get("wifi_ap", "")),
        "mesh_root": 1 if "mesh_nodes" in data else 0,
        "romversion": data.get("romversion"),
        "routername": data.get("routername"),
    }


def _moonraker_info(ip: str) -> dict[str, Any] | None:
    printer = _json_get(ip, 7125, "/printer/info")
    if not isinstance(printer, dict) or not isinstance(printer.get("result"), dict):
        return None
    result = printer["result"]
    server = _json_get(ip, 7125, "/server/info")
    sres = server.get("result") if isinstance(server, dict) else None
    return {
        "hostname": result.get("hostname"),
        "software_version": result.get("software_version"),
        "state": result.get("state"),
        "moonraker_version": sres.get("moonraker_version") if isinstance(sres, dict) else None,
    }


def _miwifi_hosts() -> list[tuple[str, credentials.Entry]]:
    """(address, stored login) of each stored Xiaomi router that can be found by its MAC
    without a sweep (this runs inside `discover`, which is itself the last resort of that)."""
    try:
        with credentials.no_migration():  # the timer must not probe an address to migrate it
            return routers.stored_hosts("miwifi")
    except RouterCliError:
        return []


def _known_mesh_nodes() -> list[str]:
    """MACs of the Xiaomi nodes earlier sweeps identified (``miwifi_info``)."""
    try:
        with Inventory() as inv:
            rows = inv.db.execute("SELECT mac FROM discovery WHERE source = 'miwifi_info'")
            return sorted(str(r["mac"]) for r in rows)
    except (RouterCliError, OSError):
        return []


# What a node's public init_info must agree with (when the record has it) before an admin
# password is sent to it; ``model`` must be recorded. The same on every node of one kit.
IDENTITY_KEYS = ("model", "hardware", "display_name")


def _recorded_info(mac: str) -> dict[str, Any] | None:
    """The ``miwifi_info`` an earlier sweep stored for the node with this MAC."""
    try:
        with Inventory() as inv:
            found = inv.fact(mac, "miwifi_info")
    except (RouterCliError, OSError, sqlite3.Error):
        return None
    return found if isinstance(found, dict) else None


def _reported_macs(init: Any) -> set[str]:
    """The MACs a node's own ``init_info`` claims (no firmware seen so far reports one)."""
    found: set[str] = set()
    for key in ("mac", "macaddr"):
        text = str(init.get(key) or "")
        if is_mac(text):
            found.add(normalize_mac(text))
    return found


def _differs_from_record(init: Any, before: dict[str, Any] | None) -> str | None:
    """Why ``init`` is not the node the ``miwifi_info`` record ``before`` was made for (None:
    it agrees). The node's own text is shown with ``!r``: it is not trusted."""
    if not before or not before.get("model"):
        return "it reports no MAC and nothing recorded earlier says what this node is"
    now = _info_fact(init) or {}
    for key in IDENTITY_KEYS:
        if before.get(key) and before[key] != now.get(key):
            return f"its {key.replace('_', ' ')} is {now.get(key)!r}, recorded {before[key]!r}"
    return None


def _unverified_node(
    mac: str, init: Any, seen: str | None, recorded: Callable[[], dict[str, Any] | None]
) -> str | None:
    """Why the box at a node's link-local address is not shown to be the node with inventory MAC
    ``mac`` (None: it is). An EUI-64 address is only a name for the MAC: any device can claim it,
    so the password is not sent on its strength. Needed, both:

    * ``seen``: the MAC the kernel's neighbour table holds for the address (after the first
      request) is ``mac``;
    * the node's own public ``init_info`` agrees: it reports ``mac`` itself (no firmware seen so
      far does), else model, hardware and display name equal the ``miwifi_info`` recorded for
      ``mac`` while it was seen at its IPv4 address. A reported MAC that is another one always
      refuses."""
    if seen is None:
        return "the neighbour table has no MAC for that address"
    if seen != mac:
        return f"the neighbour table says {seen} answers there"
    reported = _reported_macs(init)
    if reported:
        return None if mac in reported else f"it reports the MAC {sorted(reported)[0]}"
    return _differs_from_record(init, recorded())


@dataclass(frozen=True)
class _MiTarget:
    label: str
    base: str
    host_header: str | None = None
    key: tuple[str, str] | None = None  # (MAC, user) of a stored login: asked by its address
    node: tuple[str, str] | None = None  # (inventory MAC, link-local address): to be verified


def _own_login(mac: str) -> tuple[str, str] | None:
    """The login stored for the node with this MAC (a Xiaomi one), if any."""
    entry = credentials.entry(mac)
    if entry is None or not credentials.entry_is_for(entry, "miwifi"):
        return None
    user = entry.username or "admin"
    secret = credentials.password_for(entry.mac, "miwifi", user)
    return (user, secret) if secret else None


def _listed_macs(
    nodes: list[dict[str, Any]], view: list[MiClient], own_mac: str | None
) -> set[str]:
    """The MACs an authenticated node vouches for as mesh nodes: its own LAN MAC, a MAC its node
    list gives, and the node each of its clients is associated through (``via``: set by the
    node's own association tables, not by the client). Never an address: the public
    ``topo_graph`` names nodes by IPv4 address, and whoever takes that address would be
    vouched for."""
    macs = {own_mac} if own_mac else set()
    macs |= {client.via for client in view if client.via}
    macs |= {node["mac"] for node in nodes if node.get("mac")}
    return macs


class _MeshCollector:
    """One pass over the nodes of a Xiaomi mesh: what each node answered, which logins a node
    refused (they are not sent to it a second time in the run), the first working login (the
    admin password is shared across a mesh) and which MACs an AUTHENTICATED node listed as mesh
    nodes. The shared login is offered only to a link-local node on that list: a MAC the
    inventory merely remembers (anyone can answer init_info under a Xiaomi OUI) gets nothing."""

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout
        self.views: list[list[MiClient]] = []
        self.nodes: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.covered: set[str] = set()  # LAN MACs of the nodes already read
        self.refused: set[tuple[str, str]] = set()  # (stored login's MAC, password) a node refused
        self.stopped: set[str] = set()  # stored logins' MACs refused with a lock / rate limit
        self.listed: set[str] = set()  # MACs listed by a node that logged in with a stored login
        self.fallback: tuple[str, str] | None = None

    def collect(self, targets: list[_MiTarget]) -> None:
        waiting: list[_MiTarget] = []
        for target in targets:
            if target.node is not None:
                if target.label not in self.covered:  # else: already asked by its address
                    waiting.append(target)
            else:
                self._ask(target, target.key[0] if target.key else "", None)
        for target in self._ask_until_settled(waiting):
            self.errors.append(
                f"{target.label}: no node that logged in lists this MAC as a mesh node; "
                "the shared password was not sent"
            )

    def _ask_until_settled(self, waiting: list[_MiTarget]) -> list[_MiTarget]:
        """Ask the link-local nodes; the ones nobody has listed (yet) are asked again while a
        pass reads anything new: a node is listed by one asked later in the list, whatever the
        order. Returns those still unlisted."""
        while waiting:
            unlisted = [t for t in waiting if self._ask_link_local(t, t.node[0] if t.node else "")]
            if len(unlisted) == len(waiting):
                break
            waiting = unlisted
        return waiting

    def _ask_link_local(self, target: _MiTarget, mac: str) -> bool:
        """Ask a link-local node. True: nothing was sent only because no node that logged in
        has listed it (yet)."""
        entry = credentials.entry(mac)
        ident = entry.mac if entry else mac
        if ident in self.stopped:
            return False  # its login was refused by its address with a lock or a rate limit
        macs = {mac, *(entry.macs if entry else ())}
        own = _own_login(mac)
        if own and (ident, own[1]) in self.refused:
            own = None  # it refused that one by its address already
        shared = self._shared_for(ident, macs)
        if own is None and shared is None:
            return bool(self.fallback) and not self._is_listed(macs)
        refused = self._ask(target, ident, own, shared=shared)
        if refused is not None and own and isinstance(refused, PasswordRejected):
            refused = self._retry_shared(target, ident, macs)
        if refused is not None:
            self.errors.append(f"{target.label}: {refused.what}")
        return False

    def _retry_shared(
        self, target: _MiTarget, ident: str, macs: set[str]
    ) -> NotLoggedInError | None:
        """The node's own login was answered with the wrong-password code (not a lock, not a
        refusal to send one): the stale stored login is reported, and the shared login, if an
        authenticated node vouched for this node, is tried once."""
        self.errors.append(
            f"{target.label}: the login stored for this node was rejected "
            "(`router login --refresh` stores the current one)"
        )
        retry = self._shared_for(ident, macs)
        return self._ask(target, ident, None, shared=retry) if retry else None

    def _is_listed(self, macs: set[str]) -> bool:
        return bool(macs & self.listed)

    def _shared_for(self, ident: str, macs: set[str]) -> tuple[str, str] | None:
        """The shared login, when an authenticated node listed this node and the node has not
        refused it already."""
        found = self.fallback
        if found and self._is_listed(macs) and (ident, found[1]) not in self.refused:
            return found
        return None

    def _ask(
        self,
        target: _MiTarget,
        ident: str,
        own: tuple[str, str] | None,
        *,
        shared: tuple[str, str] | None = None,
    ) -> NotLoggedInError | None:
        """Ask one node. None: read (or not read for a reason already noted). A login the node
        refused is returned, not noted: the caller may have a second one to try."""
        handed: list[str] = []

        def creds() -> tuple[str, str] | None:
            if target.key is not None:
                secret = credentials.password_for(target.key[0], "miwifi", target.key[1])
                found = (target.key[1], secret) if secret else None
            else:
                found = own if own and (ident, own[1]) not in self.refused else shared
            if found:
                handed.append(found[1])
            return found

        transport = HttpTransport(target.base, timeout=self.timeout, host_header=target.host_header)
        driver = MiWiFi(transport, creds)
        try:
            C.require_detected("miwifi", target.label, transport)  # the password goes to a Xiaomi
            if self._unproven(target, driver):
                return None
            view = driver.clients()
            self._authenticated(target, driver, view, handed, own)
            return None
        except NotLoggedInError as exc:
            if handed:
                self.refused.add((ident, handed[-1]))
                if not isinstance(exc, PasswordRejected):
                    self.stopped.add(ident)  # a lock: not asked again this run, by any address
            if target.key is not None:
                self.errors.append(f"{target.label}: {exc.what}")
                return None
            return exc
        except RouterCliError as exc:
            self.errors.append(f"{target.label}: {exc.what}")
            return None
        finally:
            with contextlib.suppress(RouterCliError):
                driver.end_session()

    def _authenticated(
        self,
        target: _MiTarget,
        driver: MiWiFi,
        view: list[MiClient],
        handed: list[str],
        own: tuple[str, str] | None,
    ) -> None:
        """A node logged in and answered: keep its view; what it lists is trusted when it got in
        with a login stored for it (by its address or its own), not with the shared one."""
        if target.key is not None and self.fallback is None:
            secret = credentials.password_for(target.key[0], "miwifi", target.key[1])
            self.fallback = (target.key[1], secret) if secret else None
        if driver.lan_mac:
            self.covered.add(driver.lan_mac)
        self.views.append(view)
        nodes = driver.mesh_nodes()  # after the view is kept: a failure here loses only the list
        stored_login = target.key is not None or bool(own and handed and handed[-1] == own[1])
        if stored_login:
            self.listed |= _listed_macs(nodes, view, driver.lan_mac)
        self.nodes.extend(nodes)

    def _unproven(self, target: _MiTarget, driver: MiWiFi) -> bool:
        """Over link-local the password goes to the node that was asked for, once it proved who
        it is: True (and the reason noted) when it has not."""
        if target.node is None:
            return False
        mac, address = target.node
        why = _unverified_node(
            mac,
            driver.init_info(),
            _world.WORLD.link_local_mac(address),
            lambda: _recorded_info(mac),
        )
        if why:
            self.errors.append(
                f"{target.label}: not verified as that node ({why}); no password was sent"
            )
        return bool(why)


def _collect_miwifi(
    iface: str | None = None,
    known_nodes: list[str] | None = None,
    timeout: float = 8.0,
) -> tuple[str, list[MiClient], list[dict[str, Any]]]:
    """Every mesh node's client view, merged. The nodes with stored credentials first; then
    each known node none of them turned out to be, over IPv6 link-local (a node's IPv4
    address may be shared with another device): with its own stored login when it has one,
    else with the first node's credentials (the admin password is the same across a Xiaomi
    mesh, and only the root has IPs, names and traffic). A password goes to a link-local node
    only once it has shown who it is (:func:`_unverified_node`); one that has not is skipped and
    named. One login per node per run, ended with a logout."""
    hosts = _miwifi_hosts()
    if not hosts:
        return "no-credentials", [], []
    targets = [
        _MiTarget(host, entry.base_for(host), key=(entry.mac, entry.username or "admin"))
        for host, entry in hosts
    ]
    if iface:
        for nmac in known_nodes if known_nodes is not None else _known_mesh_nodes():
            ll = link_local(nmac, iface)
            targets.append(_MiTarget(nmac, f"https://[{ll}]", "localhost", node=(nmac, ll)))
    run = _MeshCollector(timeout)
    run.collect(targets)
    clients = merge_clients(run.views)
    status = (
        "ok" if not run.errors else ("partial: " if clients else "error: ") + "; ".join(run.errors)
    )
    return status, clients, run.nodes


def _mdns_service(svc: dict[str, Any]) -> MdnsService:
    return MdnsService(
        type=str(svc.get("type") or ""),
        name=svc.get("name"),
        port=svc.get("port"),
        txt={str(k): str(v) for k, v in (svc.get("txt") or {}).items()},
    )


def _ssdp_device(dev: dict[str, Any]) -> SsdpDevice:
    return SsdpDevice(**{k: (str(dev[k]) if dev.get(k) else None) for k in fingerprint.SSDP_KEYS})


def attribute(answer: Signals, candidates: list[str], vendors: dict[str, Any]) -> str | None:
    """Which of the MACs sharing one IPv4 address sent ``answer`` (mDNS/SSDP data): the single
    candidate whose brand (from its OUI and the rules) equals the brand the answer itself
    names. None when the answer names no brand or several candidates fit."""
    brand = classify(answer).brand
    if not brand:
        return None
    fits = [
        mac
        for mac in candidates
        if classify(Signals(mac=mac, vendor=vendors.get(mac))).brand == brand
    ]
    return fits[0] if len(fits) == 1 else None


RESCAN_S = 6 * 3600  # the scan timer's period: a device that comes back is scanned sooner
MAX_RESCAN = 4


def _rescan_targets(
    inv: Inventory, present: dict[str, str | None], excluded: set[str]
) -> list[tuple[str, str]]:
    """(ip, mac) of devices online now whose web UIs were never scanned or not in the last
    ``RESCAN_S`` (a printer that was switched off when the scan timer ran), at most
    ``MAX_RESCAN`` per run."""
    now_t = int(time.time())
    checked = {
        str(r["mac"]): str(r["checked_at"] or "")
        for r in inv.db.execute("SELECT mac, checked_at FROM scans")
    }
    out: list[tuple[str, str]] = []
    for mac, ip in present.items():
        if not ip or ip in excluded:
            continue
        with contextlib.suppress(ValueError):
            if checked.get(mac) and now_t - to_epoch(checked[mac]) < RESCAN_S:
                continue
        out.append((ip, mac))
    return sorted(out, key=lambda t: tuple(int(x) for x in t[0].split(".")))[:MAX_RESCAN]


def _scan_returning(targets: list[tuple[str, str]], self_ip: str) -> int:
    targets = [(ip, mac) for ip, mac in targets if ip != self_ip]
    if not targets:
        return 0
    with Inventory() as inv:
        known = {ip: inv.known_services(mac) for ip, mac in targets}
    results = scan_hosts(
        [(ip, mac) for ip, mac in targets],
        ports=DEFAULT_PORTS,
        extra_ports=fingerprint_only_ports(),
        known=known,
    )
    at = datetime.now(UTC).replace(microsecond=0).isoformat()
    with Inventory() as inv:
        for r in results:
            if r.mac:
                services = [s.to_json() for s in r.services]
                inv.save_scan(r.mac, r.ip, r.open_ports, services, at, r.banners)
    return len(results)


def _near(mac_a: str, mac_b: str, span: int = 16) -> bool:
    """Same first five octets and last octets within ``span`` (one box's interfaces/radios)."""
    if not mac_a or not mac_b or mac_a[:14] != mac_b[:14]:
        return False
    return abs(int(mac_a[15:], 16) - int(mac_b[15:], 16)) <= span


def _gateway_interfaces(neigh: Mapping[str, sweep.Neighbor], gw_mac: str | None) -> dict[str, str]:
    """{ip: mac} of the gateway's other interfaces in the neighbour table: a MAC numbered next to
    its LAN MAC, or one the router reported of itself at login (its stored entry; credentials.json
    is read, nothing is sent). Discovery never probes these."""
    if not gw_mac:
        return {}
    own = routers.stored_macs(gw_mac)
    return {
        ip: n.mac
        for ip, n in neigh.items()
        if n.mac and n.mac != gw_mac and (_near(n.mac, gw_mac) or n.mac in own)
    }


def _wifi_via(bssid: str, nodes: dict[str, str]) -> tuple[str | None, str | None]:
    """The mesh node (mac, name) a BSSID belongs to: radios sit next to the LAN MAC."""
    for mac, name in nodes.items():
        if bssid == mac or _near(bssid, mac, 8):
            return mac, name
    return None, None


def discover(args: Any) -> dict[str, Any]:
    started = time.monotonic()
    at = now_iso()
    now_t = to_epoch(at)
    net = netinfo.local_net(args.subnet, args.iface)
    own = netinfo.local_interfaces()
    with Inventory() as inv:
        protected = inv.protected_ips() | ({net.gateway} if net.gateway else set())
        prior_online = [ip for _mac, ip in inv.online_targets()]
        conflicts = inv.ip_conflicts(now_t - 6 * 3600, now_t + 60)
        ssdp_cache: dict[str, dict[str, str]] = {}
        for mac_row in inv.db.execute("SELECT mac FROM discovery WHERE source = 'ssdp'"):
            mac = str(mac_row["mac"])
            if _stale(inv, mac, "ssdp", DAY, now_t):
                continue
            for dev in (inv.fact(mac, "ssdp") or {}).get("devices") or []:
                if dev.get("location") and dev.get("model_name"):
                    ssdp_cache[dev["location"]] = {
                        k: v for k, v in dev.items() if k in ssdp.FIELDS and v
                    }

    targets = [] if args.no_sweep else net.hosts()
    box: dict[str, Any] = {}

    def run_ssdp() -> None:
        box["ssdp"] = ssdp.search(net.ip, 3.0)

    def run_miwifi() -> None:
        box["miwifi"] = _collect_miwifi(net.iface)

    threads = []
    if not args.no_ssdp:
        threads.append(threading.Thread(target=run_ssdp, daemon=True))
    if not args.no_miwifi:
        threads.append(threading.Thread(target=run_miwifi, daemon=True))
    for th in threads:
        th.start()

    pings = sweep.ping_sweep(targets, timeout=args.timeout) if targets else {}
    if targets and not pings:
        sweep.poke(targets)  # no ping sockets: at least make the kernel ARP everyone
    neigh = sweep.neighbors(net.iface)
    first_macs = {ip: n.mac for ip, n in neigh.items() if n.mac}
    gw_mac = neigh[net.gateway].mac if net.gateway in neigh else None
    gateway_ifaces = _gateway_interfaces(neigh, gw_mac)
    protected |= set(gateway_ifaces)
    candidates = sorted(
        (
            set(pings)
            | {ip for ip, n in neigh.items() if n.state not in sweep.DEAD_STATES}
            | set(prior_online)
        )
        - {net.ip},
        key=lambda ip: tuple(int(x) for x in ip.split(".")),
    )
    candidates = [ip for ip in candidates if ipaddress.IPv4Address(ip) in net.network]

    mdns_hosts: dict[str, mdns.MdnsHost] = {}
    nb: dict[str, list[str]] = {}

    def run_mdns() -> None:
        mdns_hosts.update(mdns.browse(candidates, net.ip, exclude=frozenset(protected)))

    def run_netbios() -> None:
        nb.update(netbios.query([ip for ip in candidates if ip not in protected], net.ip))

    later = []
    if not args.no_mdns:
        later.append(threading.Thread(target=run_mdns, daemon=True))
    if not args.no_netbios:
        later.append(threading.Thread(target=run_netbios, daemon=True))
    for th in later:
        th.start()
    for th in [*threads, *later]:
        th.join(30)
    ssdp_hosts: dict[str, ssdp.SsdpHost] = box.get("ssdp") or {}
    ssdp.describe(ssdp_hosts, exclude=frozenset(protected), cached=ssdp_cache)
    mi_status, mi_clients, mi_nodes = box.get("miwifi") or ("skipped", [], [])

    wait = SETTLE_S - (time.monotonic() - started)
    if targets and wait > 0:
        time.sleep(wait)
    neigh = sweep.neighbors(net.iface)
    # Two devices on one address: whatever answered from it cannot be told apart, so none of
    # it is attributed (and what was attributed before is dropped). Reported by `stats`.
    conflicted = {c["ip"] for c in conflicts}
    conflicted |= {
        ip for ip, n in neigh.items() if n.mac and first_macs.get(ip) not in (None, n.mac)
    }
    conflict_macs = {m for c in conflicts for m in c["macs"]}
    conflict_macs |= {n.mac for ip, n in neigh.items() if ip in conflicted and n.mac}
    conflict_macs |= {first_macs[ip] for ip in conflicted if ip in first_macs}

    responders = set(pings) | set(nb) | set(ssdp_hosts)
    responders |= {ip for ip, h in mdns_hosts.items() if h.answered}
    present: dict[str, str | None] = {}
    for ip, n in neigh.items():
        if not n.mac or ipaddress.IPv4Address(ip) not in net.network:
            continue
        if n.state in sweep.ALIVE_STATES or ip in responders:
            present[n.mac] = ip
    mi_by_mac = {c.mac: c for c in mi_clients}
    for c in mi_clients:
        if c.online and c.mac not in present:
            present[c.mac] = c.ip
    ip_mac: dict[str, str] = {}
    for ip, n in neigh.items():
        if n.mac:
            ip_mac[ip] = n.mac
    for iface in own:
        present[iface.mac] = net.ip if iface.default else None

    # Xiaomi mesh nodes: placement ("locale") and backhaul from the public topo_graph, hourly;
    # a node whose IPv4 address another device answers for is asked over IPv6 link-local
    # (every run: that answer is also how it is known to be online).
    with Inventory() as inv:
        oui_vendor = {
            str(r["mac"]): r["vendor"] for r in inv.db.execute("SELECT mac, vendor FROM devices")
        }
        known_nodes = {
            str(r["mac"])
            for r in inv.db.execute("SELECT mac FROM discovery WHERE source = 'miwifi_info'")
        }
        topo_jobs: list[tuple[str, str, bool]] = []
        if not args.no_miwifi:
            for nmac in sorted(known_nodes):
                nip = present.get(nmac)
                if nip and nip not in conflicted and nip not in protected:
                    if _stale(inv, nmac, "miwifi_topo", 3600, now_t):
                        topo_jobs.append((nmac, nip, False))
                elif not nip or nip in conflicted:
                    topo_jobs.append((nmac, link_local(nmac, net.iface), True))
        stored_topo = {m: inv.fact(m, "miwifi_topo") or {} for m in known_nodes}
        stored_info = {m: inv.fact(m, "miwifi_info") or {} for m in known_nodes}
    topo_facts: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        topo_futures = {
            pool.submit(_miwifi_topo, host, ll): (nmac, ll) for nmac, host, ll in topo_jobs
        }
        for future in concurrent.futures.as_completed(topo_futures):
            nmac, ll = topo_futures[future]
            topo = future.result()
            if topo is None:
                continue
            if ll and nmac not in present:
                present[nmac] = None  # alive, reached over IPv6; its IPv4 stays as recorded
            graph_nodes = parse_mesh_nodes(topo)
            if not graph_nodes:
                continue
            own_node = graph_nodes[0]
            own_node["root"] = len(graph_nodes) > 1 or own_node.get("mode") == 2
            topo_facts[nmac] = {k: v for k, v in own_node.items() if v is not None}
            for leaf in graph_nodes[1:]:
                leaf_ip = leaf.get("ip")
                leaf_mac = leaf.get("mac") or (
                    ip_mac.get(leaf_ip) if leaf_ip and leaf_ip not in conflicted else None
                )
                if leaf_mac:
                    merged = topo_facts.setdefault(leaf_mac, {})
                    for key, value in leaf.items():
                        if value is not None and key not in ("root", "mac"):
                            merged.setdefault(key, value)
                    merged["root"] = False

    # names of mesh nodes (for connection.via_name): the placement, else the router name
    node_names: dict[str, str] = {}
    for node in mi_nodes:
        if node.get("mac"):
            node_names[node["mac"]] = str(node.get("locale") or node.get("name") or node["mac"])
    for nmac in known_nodes | set(topo_facts):
        topo = topo_facts.get(nmac) or stored_topo.get(nmac) or {}
        info = stored_info.get(nmac) or {}
        node_names.setdefault(
            nmac,
            str(topo.get("locale") or info.get("routername") or info.get("display_name") or nmac),
        )

    sightings: dict[str, Sighting] = {}

    def sight(mac: str, present_now: bool = True) -> Sighting:
        s = sightings.get(mac)
        if s is None:
            s = sightings[mac] = Sighting(mac=mac, ip=present.get(mac), present=present_now)
        return s

    for mac in present:
        sight(mac)

    def mac_at(ip: str) -> str | None:
        return None if ip in conflicted else ip_mac.get(ip)

    sharers: dict[str, set[str]] = {ip: set() for ip in conflicted}
    for c in conflicts:
        sharers.setdefault(c["ip"], set()).update(c["macs"])
    for ip in conflicted:
        sharers[ip].update(m for m in (first_macs.get(ip), ip_mac.get(ip)) if m)
    for nmac, topo in topo_facts.items():
        sight(nmac, nmac in present).facts["miwifi_topo"] = topo

    def owner(ip: str, answer: Signals) -> str | None:
        """The MAC that sent ``answer``: the plain ARP owner, or on a shared address the one
        sharer whose own brand (from its OUI) is the brand the answer names (a Yandex Station
        and a Xiaomi node on one address: the _yandexio answer is the Yandex's)."""
        if ip not in conflicted:
            return ip_mac.get(ip)
        return attribute(answer, sorted(sharers.get(ip, set())), oui_vendor)

    for ip, ttl in pings.items():
        at_ip = mac_at(ip)
        if at_ip and ttl:
            sight(at_ip).facts["icmp"] = {"ttl": ttl}
    for ip, mhost in mdns_hosts.items():
        if not (mhost.services or mhost.hostnames):
            continue
        svc_json = [svc.to_json() for svc in mhost.services.values()][:30]
        at_ip = owner(ip, Signals(mdns=[_mdns_service(s) for s in svc_json]))
        if not at_ip:
            continue
        s = sight(at_ip, at_ip in present)
        s.facts["mdns"] = {"hostnames": mhost.hostnames[:6], "services": svc_json}
        for hostname in mhost.hostnames[:3]:
            s.names.append((hostname, "mdns"))
    for ip, shost in ssdp_hosts.items():
        devices = shost.devices()
        at_ip = owner(ip, Signals(ssdp=[_ssdp_device(d) for d in devices]))
        if at_ip:
            sight(at_ip, at_ip in present).facts["ssdp"] = {"devices": devices}
    for ip, nb_names in nb.items():
        at_ip = mac_at(ip)
        if at_ip:
            s = sight(at_ip, at_ip in present)
            s.facts["netbios"] = {"names": nb_names}
            s.names.extend((n, "netbios") for n in nb_names[:2])
    # flags: this machine, the gateway, the gateway's other interfaces
    link = netinfo.wifi_link(net.iface) if net.wireless else None
    for iface in own:
        flags: dict[str, Any] = {"self": 1, "iface": iface.name, "wireless": int(iface.wireless)}
        if iface.default and link:
            via, via_name = _wifi_via(str(link["bssid"]), node_names)
            flags.update(via=via, via_name=via_name, band=link["band"], rssi=link["rssi"])
        if not iface.default and own:
            flags["same_device_as"] = own[0].mac
        sight(iface.mac).facts["net"] = flags
    if gw_mac:
        sight(gw_mac, gw_mac in present).facts["net"] = {"gateway": 1}
    for _ip, mac in gateway_ifaces.items():
        if mac:
            sight(mac, mac in present).facts["net"] = {"gateway_iface": 1, "same_device_as": gw_mac}
    # Xiaomi mesh client data
    for c in mi_clients:
        s = sight(c.mac, c.mac in present)
        s.facts["miwifi"] = {
            "name": c.name,
            "connection": c.connection,
            "band": c.band,
            "via": c.via,
            "rssi": c.rssi,
            "signal": c.signal,
            "connected_s": c.connected_s,
            "is_ap": int(c.is_ap),
            "guest": int(c.guest),
        }
        if c.name:
            s.names.append((c.name, "miwifi"))
        if c.connection in ("wired", "wifi"):
            s.link = {
                "type": c.connection,
                "via": c.via,
                "via_name": node_names.get(c.via or ""),
                "band": c.band,
                "rssi": c.rssi,
                "source": "miwifi",
            }
        if c.rx_bytes is not None or c.rx_rate is not None:
            s.traffic = {
                "rx_bytes": c.rx_bytes,
                "tx_bytes": c.tx_bytes,
                "rx_rate": c.rx_rate,
                "tx_rate": c.tx_rate,
                "source": "miwifi",
            }

    # once-a-day HTTP facts: Xiaomi init_info, Moonraker printer info
    with Inventory() as inv:
        vendors = {
            str(r["mac"]): r["vendor"] for r in inv.db.execute("SELECT mac, vendor FROM devices")
        }
        open_ports = {
            str(r["mac"]): set(json.loads(r["open_ports"] or "[]"))
            for r in inv.db.execute("SELECT mac, open_ports FROM scans")
        }
        jobs: list[tuple[str, str, str]] = []
        for pmac, pip in present.items():
            if not pip or pip in protected or pip in conflicted or pip == net.ip:
                continue
            vendor = str(vendors.get(pmac) or "")
            if vendor.startswith("Xiaomi") and _stale(inv, pmac, "miwifi_info", DAY, now_t):
                jobs.append((pmac, pip, "miwifi_info"))
            services = {
                str(svc.get("type"))
                for svc in ((sightings.get(pmac) or Sighting(pmac)).facts.get("mdns") or {}).get(
                    "services"
                )
                or []
            }
            if (
                7125 in open_ports.get(pmac, set())
                or services & {"_moonraker._tcp", "_snapmaker._tcp"}
            ) and _stale(inv, pmac, "moonraker", DAY, now_t):
                jobs.append((pmac, pip, "moonraker"))
        health = [t for t in inv.service_targets() if t["ip"] in set(present.values())]
        if args.no_services:
            health = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        fetch = {
            pool.submit(_miwifi_info if kind == "miwifi_info" else _moonraker_info, ip): (mac, kind)
            for mac, ip, kind in jobs
        }
        checks = {
            pool.submit(check_service, t["scheme"], t["ip"], t["port"], 2.5): t for t in health
        }
        for future in concurrent.futures.as_completed(fetch):
            mac, kind = fetch[future]
            value = future.result()
            if value:
                sight(mac, mac in present).facts[kind] = value
        health_results = [(checks[f], *f.result()) for f in concurrent.futures.as_completed(checks)]

    ha_count = 0
    ha_config = args.ha_config or os.environ.get("ROUTER_CLI_HA_CONFIG")
    with Inventory() as inv:
        if ha_config:
            ha_devices = ha_registry.load(Path(ha_config).expanduser())
            known_names = {str(r["mac"]): list(r["names"]) for r in inv.selector_rows()}
            for smac, sighting in sightings.items():
                known_names.setdefault(smac, []).extend(n for n, _src in sighting.names)
            announced: dict[str, set[str]] = {}
            for fmac, fsource, fvalue in (
                (str(r["mac"]), str(r["source"]), r["value"])
                for r in inv.db.execute(
                    "SELECT mac, source, value FROM discovery WHERE source IN ('mdns', 'ssdp')"
                )
            ):
                with contextlib.suppress(ValueError, TypeError):
                    announced.setdefault(fmac, set()).update(
                        fingerprint.device_ids({fsource: json.loads(fvalue)})
                    )
            for smac, sighting in sightings.items():
                announced.setdefault(smac, set()).update(fingerprint.device_ids(sighting.facts))
            online_now = {ip: m for m, ip in present.items() if ip and ip not in conflicted}
            ever_seen = {
                str(r["mac"])
                for r in inv.db.execute("SELECT mac FROM devices WHERE first_seen IS NOT NULL")
            }
            ha_facts = ha_registry.facts_by_mac(
                ha_devices,
                inv.ip_to_mac(),
                known_names,
                ids=announced,
                online=online_now,
                seen=ever_seen | set(present),
            )
            for hmac, value in ha_facts.items():
                ha_sighting = sight(hmac, hmac in present)
                ha_sighting.facts["ha"] = value
                for ha_name in (value.get("name"), value.get("title")):
                    if ha_name:  # so `router scan --ip "Snapmaker U1"` works too
                        ha_sighting.names.append((str(ha_name), "ha"))
            ha_count = len(ha_facts)
            inv.drop_facts("ha", ha_facts)
        if conflict_macs:
            inv.forget_identity(conflict_macs)
        took = time.monotonic() - started
        result = inv.record_discovery(
            list(sightings.values()), at=at, took=took, full_sweep=bool(targets)
        )
        stamp = datetime.now(UTC).replace(microsecond=0).isoformat()
        for target, status, error in health_results:
            inv.update_service_health(target["mac"], target["port"], status, error, stamp)
        rescan = [] if args.no_services else _rescan_targets(inv, present, protected | conflicted)
    scanned = _scan_returning(rescan, net.ip)

    return {
        "at": result.at,
        "took_s": round(time.monotonic() - started, 1),
        "interface": net.iface,
        "subnet": str(net.network),
        "online": result.online,
        "new": result.new,
        "went_offline": result.went_offline,
        "ping_replies": len(pings),
        "mdns_hosts": sum(1 for h in mdns_hosts.values() if h.services or h.hostnames),
        "ssdp_hosts": len(ssdp_hosts),
        "netbios_hosts": len(nb),
        "miwifi": {"status": mi_status, "clients": len(mi_clients), "nodes": len(mi_nodes)},
        "ha_registry": ha_count if ha_config else None,
        "services_checked": len(health_results),
        "services_down": sum(1 for _t, status, _e in health_results if status is None),
        "protected": sorted(protected),
        "ip_conflicts": sorted(conflicted),
        "mi_clients_online": sum(1 for c in mi_by_mac.values() if c.online),
        "mesh_nodes_located": sum(1 for t in topo_facts.values() if t.get("locale")),
        "rescanned": scanned,
    }


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY)
    p.add_argument("--json", action="store_true")
    p.add_argument("--subnet", help="CIDR to sweep (default: the default-route interface's)")
    p.add_argument("--iface", help="interface (default: the one with the default route)")
    p.add_argument("--timeout", type=float, default=2.5, help="ping reply window, seconds")
    p.add_argument(
        "--ha-config",
        help="Home Assistant config dir to read the device registry from (read-only); "
        "env ROUTER_CLI_HA_CONFIG",
    )
    for flag, what in (
        ("--no-sweep", "the ping/ARP sweep (then no presence sample is recorded)"),
        ("--no-mdns", "mDNS"),
        ("--no-ssdp", "SSDP"),
        ("--no-netbios", "NetBIOS"),
        ("--no-miwifi", "the Xiaomi mesh API"),
        ("--no-services", "the web-service health check"),
    ):
        p.add_argument(flag, action="store_true", help=f"skip {what}")
    args = p.parse_args(argv)
    with _lock() as mine:
        if not mine:
            if args.json:
                C.emit_json({"skipped": True, "reason": "another discover is running"})
            else:
                print("another `router discover` is running; skipped")
            return 0
        summary = discover(args)
    if args.json:
        C.emit_json(summary)
        return 0
    print(
        f"{summary['online']} online on {summary['subnet']} ({summary['interface']}), "
        f"{summary['took_s']} s; new: {len(summary['new'])}; "
        f"went offline: {len(summary['went_offline'])}"
    )
    print(
        f"ping {summary['ping_replies']}, mDNS {summary['mdns_hosts']}, "
        f"SSDP {summary['ssdp_hosts']}, NetBIOS {summary['netbios_hosts']}, "
        f"Xiaomi mesh: {summary['miwifi']['status']} ({summary['miwifi']['clients']} clients), "
        f"services checked {summary['services_checked']} ({summary['services_down']} down)"
    )
    return 0
