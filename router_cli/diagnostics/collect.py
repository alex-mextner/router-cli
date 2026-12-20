"""collect — read this host and, when allowed, probe the network: one :class:`Facts`.

Reached from ``commands/diagnose.py`` and ``commands/watch.py``. Every call into the
operating system goes through the injected :class:`System` (files, programs, clock) and
:class:`Probes` (ICMP, DNS, DHCP), so tests run the whole collection against a fake host.

Passive sources, always: the default route and addresses (``ip``), sysfs, ``ethtool``,
NetworkManager's lease, the resolver configuration, ``journalctl``, the kernel's neighbour
table and the local inventory (opened read-only and never created).

Active probes, only with ``Options.active`` (``--no-active`` sends nothing at all): a bounded
ICMP burst to the gateway, the DHCP server, LAN resolvers, mesh nodes and the internet; three
DNS names per resolver; a few echoes to each factory-default router address; and one
DHCPDISCOVER. They run in parallel, so the wall time is that of the slowest (the DHCP window).
Invariant: the gateway sees ICMP and ARP from here, never HTTP.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Protocol

from . import dhcp, hostnet, journal
from .facts import DNS_NAMES, FACTORY_GATEWAYS, INTERNET_TARGET, Facts
from .inventory_facts import InventoryUnavailable, load_inventory
from .probes import DnsAnswer, PingStats, dns_query, icmp_burst
from .system import System

PING_COUNT = 10
PING_INTERVAL_S = 0.2  # the fastest the unprivileged ping program allows
PING_TIMEOUT_S = 1.0
FACTORY_COUNT = 3
FACTORY_TIMEOUT_S = 0.6
DNS_TIMEOUT_S = 2.0
MAX_WORKERS = 32  # every probe at once: they mostly wait

_MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

VendorOf = Callable[[str], str | None]


def no_vendor(mac: str) -> str | None:
    return None


class PingProbe(Protocol):
    def __call__(
        self,
        target: str,
        *,
        system: System,
        count: int,
        interval: float,
        timeout: float,
        iface: str | None,
        on_link: bool,
    ) -> PingStats: ...


class DnsProbe(Protocol):
    def __call__(self, server: str, name: str, *, timeout: float) -> DnsAnswer: ...


class DhcpProbe(Protocol):
    def __call__(self, iface: str, mac: bytes) -> dhcp.ProbeResult: ...


@dataclass(frozen=True)
class Probes:
    """The active network I/O; tests hand in fakes."""

    ping: PingProbe = icmp_burst
    query: DnsProbe = dns_query
    discover: DhcpProbe = dhcp.probe


@dataclass(frozen=True)
class Options:
    window: timedelta  # how far back the journal is read
    active: bool
    iface: str | None = None
    targets: tuple[str, ...] = ()  # extra addresses to ping (active only)
    inventory: Path | None = None  # None: do not read an inventory


def host_facts(system: System, options: Options, vendor_of: VendorOf = no_vendor) -> Facts:
    """Everything that is cheap to read and needs no journal and no probe."""
    now = system.now()
    facts = Facts(now=now, since=now - options.window, active=options.active, vendor_of=vendor_of)
    _network(system, facts, options.iface)
    if facts.iface is not None:
        facts.mac = _mac(system, facts.iface)
        facts.link = hostnet.link_state(system, facts.iface)
        facts.ethtool = hostnet.ethtool(system, facts.iface)
        facts.lease = hostnet.current_lease(system, facts.iface)
    facts.resolvers = hostnet.resolvers(system, facts.iface)
    _inventory(facts, options.inventory)
    return facts


def collect(
    system: System, probes: Probes, options: Options, vendor_of: VendorOf = no_vendor
) -> Facts:
    facts = host_facts(system, options, vendor_of)
    if facts.iface is not None:
        lines, error, caveat = journal.read_journal(system, facts.iface, facts.since)
        facts.journal = journal.analyse(lines, facts.iface)
        facts.journal.error, facts.journal.caveat = error, caveat
    if options.active:
        _probe(system, probes, facts, options.targets)
    # read last: the probes taught the kernel who lives on this wire
    facts.neighbours = hostnet.neighbours(system)
    return facts


# ── passive ──────────────────────────────────────────────────────────────────
def _network(system: System, facts: Facts, wanted: str | None) -> None:
    facts.routes = hostnet.routes(system)
    facts.addresses = hostnet.addresses(system)
    route = hostnet.default_route([r for r in facts.routes if wanted is None or r.iface == wanted])
    facts.iface = wanted or (route.iface if route else None)
    facts.gateway = route.gateway if route else None
    own = next((a for a in facts.addresses if a.iface == facts.iface), None)
    if own is not None:
        facts.local_ip, facts.network = own.address, own.network


def _mac(system: System, iface: str) -> str | None:
    text = (system.read_text(f"/sys/class/net/{iface}/address") or "").strip().lower()
    return text if _MAC.match(text) and text != "00:00:00:00:00:00" else None


def _inventory(facts: Facts, path: Path | None) -> None:
    if path is None:
        return
    try:
        facts.inventory = load_inventory(path, facts.now, gateway_ip=facts.gateway)
    except InventoryUnavailable as exc:
        facts.inventory_error = str(exc)


# ── active ───────────────────────────────────────────────────────────────────
def _on_lan(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return ip.is_private and not ip.is_loopback


def probe_roles(facts: Facts, extra: Sequence[str]) -> dict[str, str]:
    """address -> what it is, the first role an address has wins."""
    wanted: list[tuple[str | None, str]] = [
        (facts.gateway, "gateway"),
        (INTERNET_TARGET, "internet"),
        (facts.lease.server_id if facts.lease else None, "dhcp-server"),
    ]
    if facts.resolvers is not None:
        wanted += [(ip, "dns") for ip in facts.resolvers.upstream if _on_lan(ip)]
    if facts.inventory is not None:
        wanted += [(node.ip, "mesh-node") for node in facts.inventory.mesh_nodes]
    wanted += [(ip, "target") for ip in extra]
    roles: dict[str, str] = {}
    for address, role in wanted:
        if address and address not in roles:
            roles[address] = role
    return roles


def _questions(facts: Facts) -> list[tuple[str, str]]:
    found = facts.resolvers
    if found is None:
        return []
    servers = [*([found.stub] if found.stub else []), *found.upstream]
    return [(server, name) for server in servers for name in DNS_NAMES]


def _burst(
    system: System,
    probes: Probes,
    iface: str | None,
    address: str,
    *,
    count: int,
    timeout: float,
    on_link: bool,
) -> PingStats:
    return probes.ping(
        address,
        system=system,
        count=count,
        interval=PING_INTERVAL_S,
        timeout=timeout,
        iface=iface,
        on_link=on_link,
    )


def _discover(probes: Probes, facts: Facts) -> dhcp.ProbeResult | None:
    if facts.iface is None or facts.mac is None:
        return None
    return probes.discover(facts.iface, bytes.fromhex(facts.mac.replace(":", "")))


def _probe(system: System, probes: Probes, facts: Facts, extra: Sequence[str]) -> None:
    roles = probe_roles(facts, extra)
    factory = [ip for ip in FACTORY_GATEWAYS if ip not in (facts.gateway, facts.local_ip)]
    iface = facts.iface
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        offer = pool.submit(_discover, probes, facts)
        pings = {
            ip: pool.submit(
                _burst,
                system,
                probes,
                iface,
                ip,
                count=PING_COUNT,
                timeout=PING_TIMEOUT_S,
                on_link=False,
            )
            for ip in roles
        }
        on_link = {
            ip: pool.submit(
                _burst,
                system,
                probes,
                iface,
                ip,
                count=FACTORY_COUNT,
                timeout=FACTORY_TIMEOUT_S,
                on_link=True,
            )
            for ip in factory
        }
        answers = [
            pool.submit(probes.query, server, name, timeout=DNS_TIMEOUT_S)
            for server, name in _questions(facts)
        ]
        facts.roles = roles
        facts.pings = {ip: job.result() for ip, job in pings.items()}
        facts.factory_pings = {ip: job.result() for ip, job in on_link.items()}
        facts.dns = [job.result() for job in answers]
        facts.dhcp = offer.result()
