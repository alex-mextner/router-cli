"""A whole fake host and fake probes for the command tests: no network, no root, no router.

``make_host`` answers what ``collect`` asks (``ip -j``, sysfs, ``nmcli``, ``journalctl``,
resolv.conf) for the synthetic LAN of ``diag_helpers``; ``FakeProbes`` answers the ICMP, DNS and
DHCP probes and records every call, so a test can prove that ``--no-active`` sent nothing.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from diag_helpers import (
    DHCP_SERVER,
    GATEWAY,
    GATEWAY_MAC,
    IFACE,
    LOCAL_IP,
    LOCAL_MAC,
    FakeSystem,
    at,
)

from router_cli.diagnostics.collect import Probes
from router_cli.diagnostics.dhcp import ProbeResult
from router_cli.diagnostics.probes import DnsAnswer, PingStats
from router_cli.diagnostics.system import System

NMCLI = f"""\
DHCP4.OPTION[1]:broadcast_address = 192.0.2.255
DHCP4.OPTION[2]:dhcp_lease_time = 3600
DHCP4.OPTION[3]:dhcp_server_identifier = {DHCP_SERVER}
DHCP4.OPTION[4]:domain_name_servers = {GATEWAY} 1.1.1.1
DHCP4.OPTION[5]:expiry = 1797544086
DHCP4.OPTION[6]:ip_address = {LOCAL_IP}
DHCP4.OPTION[7]:routers = {GATEWAY}
DHCP4.OPTION[8]:subnet_mask = 255.255.255.0
"""


def neighbour(ip: str, mac: str | None = None, state: str = "REACHABLE") -> dict[str, object]:
    entry: dict[str, object] = {"dst": ip, "dev": IFACE, "state": [state]}
    if mac:
        entry["lladdr"] = mac
    return entry


def make_host(
    *,
    journal: Sequence[str] = (),
    neighbours: Sequence[dict[str, object]] | None = None,
    carrier: bool = True,
    now: datetime | None = None,
) -> FakeSystem:
    system = FakeSystem()
    system.clock.current = now or at(17, 21, 0)
    base = f"/sys/class/net/{IFACE}"
    system.files |= {
        f"{base}/address": f"{LOCAL_MAC}\n",
        f"{base}/carrier": "1\n" if carrier else "0\n",
        f"{base}/operstate": "up\n" if carrier else "down\n",
        f"{base}/device/uevent": "",  # a physical NIC
        "/etc/resolv.conf": f"nameserver {GATEWAY}\nnameserver 1.1.1.1\n",
    }
    route = {"dst": "default", "gateway": GATEWAY, "dev": IFACE, "protocol": "dhcp", "metric": 100}
    system.on("ip", "-j", "-4", "route", "show", out=json.dumps([route]))
    address = {"family": "inet", "local": LOCAL_IP, "prefixlen": 24, "scope": "global"}
    system.on(
        "ip",
        "-j",
        "-4",
        "addr",
        "show",
        out=json.dumps([{"ifname": IFACE, "addr_info": [address | {"dynamic": True}]}]),
    )
    table = (
        [neighbour(GATEWAY, GATEWAY_MAC), neighbour(DHCP_SERVER, "02:00:00:00:00:39")]
        if neighbours is None
        else list(neighbours)
    )
    system.on("ip", "-j", "-s", "-4", "neigh", "show", out=json.dumps(table))
    system.on("nmcli", "-t", "-f", "DHCP4", "device", "show", IFACE, out=NMCLI)
    system.on("journalctl", out="\n".join(journal))
    return system


def alive(target: str, count: int, rtt: float = 1.5) -> PingStats:
    return PingStats(target, count, count, (rtt,) * count)


def silent(target: str, count: int) -> PingStats:
    return PingStats(target, count, 0, (), "timeout")


@dataclass
class FakeProbes:
    """Answers every address, except ``down``; factory addresses answer only if in ``on_link``."""

    down: set[str] = field(default_factory=set)
    on_link: set[str] = field(default_factory=set)
    dns_broken: set[str] = field(default_factory=set)
    dhcp_result: ProbeResult | None = None
    # (from, until, addresses): the addresses answer nothing in that stretch of the clock
    blackout: tuple[datetime, datetime, set[str]] | None = None
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def ping(
        self,
        target: str,
        *,
        system: System,
        count: int,
        interval: float,
        timeout: float,
        iface: str | None,
        on_link: bool,
    ) -> PingStats:
        self.calls.append(("ping", target, "on-link" if on_link else "routed"))
        if on_link:
            answers = target in self.on_link
        else:
            dark = self.blackout is not None and (
                self.blackout[0] <= system.now() < self.blackout[1] and target in self.blackout[2]
            )
            answers = target not in self.down and not dark
        return alive(target, count) if answers else silent(target, count)

    def query(self, server: str, name: str, *, timeout: float) -> DnsAnswer:
        self.calls.append(("dns", server, name))
        if server in self.dns_broken:
            return DnsAnswer(server, name, False, None, error="timeout")
        return DnsAnswer(server, name, True, 12.0, rcode=0, answers=1)

    def discover(self, iface: str, mac: bytes) -> ProbeResult:
        self.calls.append(("dhcp", iface))
        return self.dhcp_result or ProbeResult("ok", (), sent=2)

    def bundle(self) -> Probes:
        return Probes(ping=self.ping, query=self.query, discover=self.discover)
