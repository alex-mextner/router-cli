"""hostnet — this host's own view of its network, read without sending anything.

Addresses and routes (``ip -j``), the neighbour table with the ages the kernel keeps
(``ip -j -s neigh``: when an entry was last used and last confirmed reachable), the NIC's
carrier counters (``/sys/class/net``), ``ethtool`` settings and error counters, the DHCP lease
NetworkManager holds (``nmcli``), and the resolvers in use. Every reader goes through the
:class:`~.system.System`; every parser is a pure function of the command's output, so a
tool that is missing or a file that is unreadable is simply an empty answer.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, replace

from .system import System


def _json_list(text: str) -> list[dict[str, object]]:
    try:
        data = json.loads(text or "[]")
    except ValueError:
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def _int(value: object) -> int | None:
    try:
        return int(str(value))
    except ValueError:
        return None


# ── addresses and routes ─────────────────────────────────────────────────────
@dataclass(frozen=True)
class IfaceAddress:
    iface: str
    address: str
    prefix: int
    dynamic: bool
    physical: bool = False  # backed by a device (not a bridge, veth, tunnel or docker network)

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.address}/{self.prefix}", strict=False)


def parse_addresses(text: str) -> list[IfaceAddress]:
    """The global-scope IPv4 addresses in ``ip -j -4 addr show``."""
    found: list[IfaceAddress] = []
    for link in _json_list(text):
        infos = link.get("addr_info")
        for info in infos if isinstance(infos, list) else []:
            if not isinstance(info, dict) or info.get("scope") != "global":
                continue
            prefix = _int(info.get("prefixlen"))
            if prefix is None or "local" not in info:
                continue
            found.append(
                IfaceAddress(
                    iface=str(link.get("ifname")),
                    address=str(info["local"]),
                    prefix=prefix,
                    dynamic=bool(info.get("dynamic")),
                )
            )
    return found


def addresses(system: System) -> list[IfaceAddress]:
    result = system.run(["ip", "-j", "-4", "addr", "show"])
    return [
        replace(a, physical=system.exists(f"/sys/class/net/{a.iface}/device"))
        for a in parse_addresses(result.out)
    ]


@dataclass(frozen=True)
class Route:
    dst: str  # "default" or a CIDR
    gateway: str | None
    iface: str
    metric: int
    protocol: str | None
    prefsrc: str | None


def parse_routes(text: str) -> list[Route]:
    return [
        Route(
            dst=str(item.get("dst")),
            gateway=str(item["gateway"]) if item.get("gateway") else None,
            iface=str(item.get("dev")),
            metric=_int(item.get("metric")) or 0,
            protocol=str(item["protocol"]) if item.get("protocol") else None,
            prefsrc=str(item["prefsrc"]) if item.get("prefsrc") else None,
        )
        for item in _json_list(text)
    ]


def routes(system: System) -> list[Route]:
    return parse_routes(system.run(["ip", "-j", "-4", "route", "show"]).out)


def default_route(table: list[Route]) -> Route | None:
    """The default route that wins: the lowest metric."""
    defaults = [r for r in table if r.dst == "default" and r.gateway]
    return min(defaults, key=lambda r: r.metric) if defaults else None


# ── the neighbour (ARP) table ────────────────────────────────────────────────
UNRESOLVED = frozenset({"FAILED", "INCOMPLETE"})


@dataclass(frozen=True)
class Neighbour:
    ip: str
    iface: str
    mac: str | None
    state: str
    probes: int | None = None
    used_s: int | None = None  # seconds since the kernel last used the entry
    confirmed_s: int | None = None  # seconds since it was last confirmed reachable
    updated_s: int | None = None

    @property
    def resolved(self) -> bool:
        return self.mac is not None and self.state not in UNRESOLVED


def parse_neighbours(text: str) -> list[Neighbour]:
    found: list[Neighbour] = []
    for item in _json_list(text):
        states = item.get("state")
        mac = item.get("lladdr")
        found.append(
            Neighbour(
                ip=str(item.get("dst")),
                iface=str(item.get("dev")),
                mac=str(mac).lower() if mac else None,
                state=str(states[0]) if isinstance(states, list) and states else "UNKNOWN",
                probes=_int(item.get("probes")),
                used_s=_int(item.get("used")),
                confirmed_s=_int(item.get("confirmed")),
                updated_s=_int(item.get("updated")),
            )
        )
    return found


def neighbours(system: System, iface: str | None = None) -> list[Neighbour]:
    """The kernel's IPv4 neighbour table, with ages (empty when ``ip`` is not available)."""
    argv = ["ip", "-j", "-s", "-4", "neigh", "show"]
    if iface:
        argv += ["dev", iface]
    return parse_neighbours(system.run(argv).out)


# ── the NIC ──────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class LinkState:
    iface: str
    carrier: bool | None  # None: the kernel would not say (the interface is down)
    operstate: str | None
    speed_mbps: int | None
    duplex: str | None
    changes: int | None  # carrier changes since boot
    ups: int | None
    downs: int | None


def link_state(system: System, iface: str) -> LinkState:
    def read(name: str) -> str | None:
        text = system.read_text(f"/sys/class/net/{iface}/{name}")
        return text.strip() if text is not None and text.strip() else None

    carrier = read("carrier")
    speed = _int(read("speed"))
    return LinkState(
        iface=iface,
        carrier=None if carrier is None else carrier == "1",
        operstate=read("operstate"),
        speed_mbps=speed if speed is not None and speed > 0 else None,
        duplex=read("duplex"),
        changes=_int(read("carrier_changes")),
        ups=_int(read("carrier_up_count")),
        downs=_int(read("carrier_down_count")),
    )


@dataclass(frozen=True)
class Ethtool:
    speed_mbps: int | None
    duplex: str | None
    autoneg: bool | None
    link_detected: bool | None
    max_speed_mbps: int | None  # the fastest mode the NIC supports
    counters: dict[str, int]


_BASE = re.compile(r"(\d+)base", re.I)
# counters that mean frames were damaged or lost on the wire or in the NIC
ERROR_COUNTERS = (
    "rx_errors",
    "tx_errors",
    "rx_crc_errors",
    "crc_errors",
    "align_errors",
    "rx_frame_errors",
    "rx_length_errors",
    "rx_over_errors",
    "rx_fifo_errors",
    "tx_aborted_errors",
    "tx_aborted",
    "tx_carrier_errors",
    "tx_fifo_errors",
    "tx_underrun",
)


def parse_ethtool(settings: str, stats: str) -> Ethtool:
    speed = re.search(r"^\s*Speed:\s*(\d+)Mb/s", settings, re.M)
    duplex = re.search(r"^\s*Duplex:\s*(\w+)", settings, re.M)
    autoneg = re.search(r"^\s*Auto-negotiation:\s*(\w+)", settings, re.M)
    detected = re.search(r"^\s*Link detected:\s*(\w+)", settings, re.M)
    supported = re.search(
        r"Supported link modes:(?P<modes>.*?)(?=^\s*[A-Z][\w -]*:)", settings, re.M | re.S
    )
    rates = [int(n) for n in _BASE.findall(supported["modes"])] if supported else []
    counters = {
        m["name"]: int(m["value"])
        for m in re.finditer(r"^\s+(?P<name>[\w.\[\]-]+):\s+(?P<value>\d+)\s*$", stats, re.M)
    }
    return Ethtool(
        speed_mbps=int(speed[1]) if speed else None,
        duplex=duplex[1].lower() if duplex and duplex[1].lower() in ("full", "half") else None,
        autoneg=(autoneg[1].lower() == "on") if autoneg else None,
        link_detected=(detected[1].lower() == "yes") if detected else None,
        max_speed_mbps=max(rates) if rates else None,
        counters=counters,
    )


def ethtool(system: System, iface: str) -> Ethtool | None:
    """``ethtool`` settings and counters of ``iface``; None when it is not installed or the
    NIC reports nothing."""
    settings = system.run(["ethtool", iface])
    if not settings.ok or not settings.out.strip():
        return None
    stats = system.run(["ethtool", "-S", iface])
    return parse_ethtool(settings.out, stats.out if stats.ok else "")


# ── the DHCP lease NetworkManager holds ──────────────────────────────────────
@dataclass(frozen=True)
class CurrentLease:
    address: str
    mask: str | None
    server_id: str | None
    lease_s: int | None
    routers: tuple[str, ...]
    dns: tuple[str, ...]
    expiry: int | None  # epoch seconds


_OPTION = re.compile(r"^DHCP4\.OPTION\[\d+\]:(?P<key>\w+) = (?P<value>.*)$", re.M)


def parse_nmcli_dhcp(text: str) -> CurrentLease | None:
    options = {m["key"]: m["value"].strip() for m in _OPTION.finditer(text)}
    if "ip_address" not in options:
        return None
    return CurrentLease(
        address=options["ip_address"],
        mask=options.get("subnet_mask"),
        server_id=options.get("dhcp_server_identifier"),
        lease_s=_int(options.get("dhcp_lease_time")),
        routers=tuple(options.get("routers", "").split()),
        dns=tuple(options.get("domain_name_servers", "").split()),
        expiry=_int(options.get("expiry")),
    )


def current_lease(system: System, iface: str) -> CurrentLease | None:
    result = system.run(["nmcli", "-t", "-f", "DHCP4", "device", "show", iface])
    return parse_nmcli_dhcp(result.out) if result.ok else None


# ── resolvers ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Resolvers:
    upstream: tuple[str, ...]  # the servers that actually answer (IPv4)
    stub: str | None  # a local forwarder in /etc/resolv.conf (systemd-resolved's 127.0.0.53)
    source: str


def _v4(addresses_: list[str]) -> list[str]:
    found = []
    for item in addresses_:
        try:
            ipaddress.IPv4Address(item)
        except ValueError:
            continue
        found.append(item)
    return found


def parse_resolv_conf(text: str) -> list[str]:
    return _v4(
        [
            parts[1]
            for line in text.splitlines()
            if len(parts := line.split()) >= 2 and parts[0] == "nameserver"
        ]
    )


def parse_resolvectl_dns(text: str, iface: str | None) -> list[str]:
    """Servers of the global scope and of ``iface`` in ``resolvectl dns``."""
    found: list[str] = []
    for line in text.splitlines():
        match = re.match(r"^(?:Global|Link \d+ \((?P<link>[^)]+)\)):\s*(?P<servers>.*)$", line)
        if match and (match["link"] is None or match["link"] == iface):
            found += match["servers"].split()
    return list(dict.fromkeys(_v4(found)))


def resolvers(system: System, iface: str | None) -> Resolvers:
    conf = parse_resolv_conf(system.read_text("/etc/resolv.conf") or "")
    real = [ns for ns in conf if not ipaddress.IPv4Address(ns).is_loopback]
    if real:
        return Resolvers(tuple(real), None, "/etc/resolv.conf")
    stub = conf[0] if conf else None
    result = system.run(["resolvectl", "dns"])
    if result.ok:
        upstream = parse_resolvectl_dns(result.out, iface)
        if upstream:
            return Resolvers(tuple(upstream), stub, "resolvectl")
    upstream = parse_resolv_conf(system.read_text("/run/systemd/resolve/resolv.conf") or "")
    upstream = [ns for ns in upstream if not ipaddress.IPv4Address(ns).is_loopback]
    return Resolvers(tuple(upstream), stub, "systemd-resolved" if upstream else "none")
