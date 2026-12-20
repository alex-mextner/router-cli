"""facts — everything a check may look at, gathered once, and the helpers they share.

:class:`Facts` is plain data. The collector (:mod:`.collect`) fills it from the host, the
journal, the inventory and — unless ``--no-active`` — the probes; the checks
(:mod:`.check_link`, :mod:`.check_dhcp`, :mod:`.check_reach`, :mod:`.check_inventory`) turn
it into findings and never do I/O themselves, so each can be tested with a hand-made ``Facts``.
A field that could not be read is None/empty and the check that needs it says so in its status.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from . import dhcp, hostnet, journal
from .devices import DeviceReport
from .findings import CheckStatus, Finding
from .inventory_facts import InventoryFacts
from .probes import DnsAnswer, PingStats

# Addresses a router answers on out of the box. Finding one of these on a LAN whose gateway
# is somewhere else means a second router is on the wire in its factory configuration.
FACTORY_GATEWAYS: dict[str, str] = {
    "192.168.31.1": "Xiaomi / Redmi routers",
    "192.168.1.1": "many consumer routers (TP-Link, D-Link, Huawei, ZTE, ...)",
    "192.168.2.1": "many consumer routers (Huawei, Netgear, ...)",
    "192.168.8.1": "Huawei mobile / LTE routers",
    "10.0.0.1": "many ISP-supplied and Ubiquiti-style routers",
    "10.0.1.1": "Apple AirPort and similar routers",
}

INTERNET_TARGET = "1.1.1.1"
DNS_NAMES = ("example.com", "cloudflare.com", "wikipedia.org")


@dataclass
class Contributed:
    """What other modules add (see the adapter in ``commands/diagnose.py``): their findings
    replace the inventory-only fallbacks of this package. None: not available, fall back."""

    mesh: list[Finding] | None = None
    gateway: list[Finding] | None = None
    devices: list[DeviceReport] = field(default_factory=list)  # read with stored credentials
    notes: list[CheckStatus] = field(default_factory=list)


@dataclass
class Facts:
    now: datetime
    since: datetime
    active: bool
    iface: str | None = None
    local_ip: str | None = None
    network: ipaddress.IPv4Network | None = None
    gateway: str | None = None
    mac: str | None = None
    addresses: list[hostnet.IfaceAddress] = field(default_factory=list)
    routes: list[hostnet.Route] = field(default_factory=list)
    neighbours: list[hostnet.Neighbour] = field(default_factory=list)
    link: hostnet.LinkState | None = None
    ethtool: hostnet.Ethtool | None = None
    lease: hostnet.CurrentLease | None = None
    resolvers: hostnet.Resolvers | None = None
    journal: journal.JournalFacts | None = None
    inventory: InventoryFacts | None = None
    inventory_error: str | None = None
    # what active probes returned (empty when they did not run)
    pings: dict[str, PingStats] = field(default_factory=dict)
    roles: dict[str, str] = field(default_factory=dict)  # probed address -> what it is
    factory_pings: dict[str, PingStats] = field(default_factory=dict)
    dns: list[DnsAnswer] = field(default_factory=list)
    dhcp: dhcp.ProbeResult | None = None
    vendor_of: Callable[[str], str | None] = lambda mac: None

    def neighbour(self, ip: str) -> hostnet.Neighbour | None:
        return next((n for n in self.neighbours if n.ip == ip and n.iface == self.iface), None) or (
            next((n for n in self.neighbours if n.ip == ip), None)
        )

    @property
    def gateway_mac(self) -> str | None:
        entry = self.neighbour(self.gateway) if self.gateway else None
        return entry.mac if entry is not None and entry.resolved else None


# ── wording helpers shared by the checks ─────────────────────────────────────
def clock(moment: datetime) -> str:
    return moment.strftime("%H:%M:%S")


def day_clock(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def vendor_text(facts: Facts, mac: str | None) -> str:
    """``02:00:00:00:00:01 (Vendor)`` for a MAC, or just the MAC."""
    if not mac:
        return "unknown MAC"
    vendor = facts.vendor_of(mac)
    return f"{mac} ({vendor})" if vendor else mac
