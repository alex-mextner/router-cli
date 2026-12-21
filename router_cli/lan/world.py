"""world — everything router lookup asks of the live LAN, behind one seam.

Finding a router again by its MAC (``router_cli.addresses``), migrating an old credentials
file, and ``router login`` listing the routers on the LAN all need the same few things: the
kernel neighbour table, "which MAC answers at this address NOW", a sweep of the local subnet,
a full ``discover`` run and an HTTP transport to an address. They go through :data:`WORLD`
so a test can install an in-process fake LAN (``tests/fakelan.py``) and nothing here ever
touches a network under test.

Everything the real implementation sends is ICMP or ARP (the gateway is never HTTP-probed by
address lookup); HTTP is only what ``transport`` hands to a caller that asked for it.
"""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Mapping

from ..config import default_gateway
from ..http import HttpTransport, Transport
from . import sweep
from .sweep import DEAD_STATES, Neighbor


class World:
    """The real LAN. Subclass (or replace) to fake it."""

    def gateway(self) -> str:
        """The IPv4 default gateway, or ''."""
        return default_gateway()

    def neighbors(self) -> Mapping[str, Neighbor]:
        """The kernel neighbour (ARP) table; no packet is sent."""
        return sweep.neighbors()

    def mac_at(self, ip: str, timeout: float = 0.6) -> str | None:
        """The MAC that answers at ``ip`` right now (lowercase colon form), or None.

        ONE round of probing: an ICMP echo (the kernel ARPs for the address first, and a reply
        proves the box behind the table's MAC is the one answering), and for a host that does
        not answer ping a UDP poke and a short wait for its neighbour entry to turn
        REACHABLE. A STALE entry that nothing confirmed is never an answer."""
        half = timeout / 2
        if ip in sweep.ping_sweep([ip], timeout=half):
            found = self.neighbors().get(ip)
            if found and found.mac and found.state not in DEAD_STATES:
                return found.mac
        sweep.poke([ip])
        deadline = time.monotonic() + half
        while True:
            found = self.neighbors().get(ip)
            if found and found.mac and found.state in sweep.ALIVE_STATES:
                return found.mac
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.05)

    def link_local_mac(self, address: str) -> str | None:
        """The MAC the kernel's neighbour table holds for an IPv6 link-local ``address``
        (``fe80::1%eth0``), or None: no entry, or one that did not resolve. No packet is sent:
        it is what answered the traffic already exchanged with that address, so it is asked
        after the first request, never instead of one."""
        host, _, iface = address.partition("%")
        try:  # the kernel prints fe80::ff:fe00:a0 where link_local() writes fe80::0:ff:fe00:a0
            canonical = str(ipaddress.IPv6Address(host))
        except ValueError:
            return None
        if not iface:
            return None
        found = sweep.neighbors6(iface).get(canonical)
        if found and found.mac and found.state not in DEAD_STATES:
            return found.mac
        return None

    def sweep(self) -> dict[str, str]:
        """ICMP + ARP over the local subnet: {ip: mac} of the hosts that ANSWERED (an echo
        reply, or a neighbour entry the kernel just confirmed). A STALE / DELAY entry that
        nothing answered for is a memory of a box that may be gone, not a sighting."""
        from . import netinfo

        net = netinfo.local_net()
        hosts = net.hosts()
        replied = sweep.ping_sweep(hosts, timeout=1.5)
        sweep.poke(hosts)
        return {
            ip: n.mac
            for ip, n in self.neighbors().items()
            if n.mac and n.state not in DEAD_STATES and (ip in replied or n.state == "REACHABLE")
        }

    def discover(self) -> None:
        """One full ``router discover`` run (mDNS, SSDP, ...): the last resort. It takes the
        same lock as the timer's run and skips itself when that one is running."""
        import sqlite3
        from argparse import Namespace

        from .._errors import NetworkError
        from ..commands import discover as _discover

        args = Namespace(
            subnet=None,
            iface=None,
            timeout=2.5,
            ha_config=None,
            no_sweep=False,
            no_mdns=False,
            no_ssdp=False,
            no_netbios=False,
            no_miwifi=True,
            no_services=True,
        )
        try:
            with _discover._lock() as mine:
                if mine:
                    _discover.discover(args)
        except (sqlite3.Error, OSError) as exc:
            raise NetworkError(
                what="discover failed", why=str(exc), how="run `router discover`"
            ) from exc

    def transport(self, base: str, timeout: float = 8.0) -> Transport:
        return HttpTransport(base, timeout=timeout)


WORLD: World = World()
