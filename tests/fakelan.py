"""An in-process fake LAN: the seam ``router_cli.lan.world.WORLD`` is replaced by a ``FakeLan``
whose devices are plain objects (a MAC set, an address, a fake HTTP transport). Routers move
(DHCP renew), go silent and answer ARP as another device, and every probe the tool sends is
recorded, so a test states "one probe" and means it. Nothing here touches a socket or sleeps.

``tests/conftest.py`` installs an EMPTY ``FakeLan`` (and temp config/data/cache dirs) for every
test, so no test can reach a real LAN or read the owner's credentials / inventory.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

from router_cli._errors import NetworkError
from router_cli.drivers.miwifi import password_hash
from router_cli.http import HttpRequest, Transport, check_path
from router_cli.lan.sweep import Neighbor
from router_cli.lan.world import World


@dataclass
class FakeDevice:
    ip: str
    mac: str
    macs: tuple[str, ...] = ()
    transport: Transport | None = None  # None: answers ARP, not HTTP
    alive: bool = True  # False: silent (powered off / unplugged)
    arp: bool = True  # False: HTTP works but ARP never shows it (a router behind a router)


@dataclass
class FakeLan(World):
    devices: dict[str, FakeDevice] = field(default_factory=dict)  # by address
    table: dict[str, tuple[str, str]] = field(default_factory=dict)  # ip -> (mac, state)
    gateway_ip: str = ""
    calls: list[tuple[str, str]] = field(default_factory=list)  # (kind, argument)
    bases: list[str] = field(default_factory=list)  # every base URL a transport was asked for
    down_bases: set[str] = field(default_factory=set)  # base URLs that do not answer
    link_local: dict[str, str] = field(default_factory=dict)  # fe80::...%iface -> its L2 MAC

    def add(
        self,
        ip: str,
        mac: str,
        transport: Transport | None = None,
        *,
        macs: tuple[str, ...] = (),
        alive: bool = True,
        arp: bool = True,
    ) -> FakeDevice:
        device = FakeDevice(ip, mac, (mac, *macs), transport, alive, arp)
        self.devices[ip] = device
        return device

    def move(self, mac: str, new_ip: str) -> None:
        """A DHCP renew: the box now answers at ``new_ip``; the kernel still remembers it at
        the old address (STALE) until something re-resolves it."""
        for ip, device in list(self.devices.items()):
            if device.mac == mac:
                del self.devices[ip]
                self.table[ip] = (mac, "STALE")
                device.ip = new_ip
                self.devices[new_ip] = device
                return
        raise KeyError(mac)

    def take_over(self, ip: str, mac: str, transport: Transport | None = None) -> FakeDevice:
        """Another box gets ``ip`` (the old table entry for it stays STALE)."""
        old = self.devices.get(ip)
        if old:
            self.table[ip] = (old.mac, "STALE")
        return self.add(ip, mac, transport)

    def count(self, kind: str) -> int:
        return sum(1 for k, _ in self.calls if k == kind)

    # ── the World contract ───────────────────────────────────────────────────
    def gateway(self) -> str:
        return self.gateway_ip

    def neighbors(self) -> Mapping[str, Neighbor]:
        return {ip: Neighbor(ip, mac, state) for ip, (mac, state) in self.table.items()}

    def mac_at(self, ip: str, timeout: float = 0.6) -> str | None:
        self.calls.append(("mac_at", ip))
        device = self.devices.get(ip)
        if device is None or not device.alive or not device.arp:
            self.table[ip] = (self.table.get(ip, ("", ""))[0], "FAILED")
            return None
        self.table[ip] = (device.mac, "REACHABLE")
        return device.mac

    def link_local_mac(self, address: str) -> str | None:
        self.calls.append(("link_local_mac", address))
        return self.link_local.get(address)

    def sweep(self) -> dict[str, str]:
        self.calls.append(("sweep", ""))
        out = {}
        for ip, device in self.devices.items():
            if device.alive:
                self.table[ip] = (device.mac, "REACHABLE")
                out[ip] = device.mac
        return out

    def discover(self) -> None:
        self.calls.append(("discover", ""))
        self.sweep()

    def transport(self, base: str, timeout: float = 8.0) -> Transport:
        host = urlparse(base if "://" in base else f"http://{base}").hostname or ""
        self.calls.append(("transport", host))
        self.bases.append(base)
        if base in self.down_bases:
            raise NetworkError(
                what=f"could not reach {base}", why="timed out", how="check the cable"
            )
        device = self.devices.get(host)
        if device is None or not device.alive or device.transport is None:
            raise NetworkError(
                what=f"could not reach {host}", why="timed out", how="check the cable"
            )
        return device.transport


class MiNode:
    """A synthetic Xiaomi node: public ``init_info``, the hashed-password login, the admin
    ``misystem/status`` with its LAN MAC, and the logout."""

    def __init__(
        self, ip: str, mac: str, password: str = "secret", name: str = "Mesh Node"
    ) -> None:
        self.base_url = f"http://{ip}"
        self.mac = mac
        self.password = password
        self.name = name
        self.token: str | None = None
        self.logins = 0
        self.logouts = 0
        self.sent: list[HttpRequest] = []

    def get(self, path: str) -> str:
        check_path(path)
        if path.endswith("init_info"):
            return json.dumps(
                {
                    "model": "xiaomi.router.synth",
                    "hardware": "SYN1",
                    "displayName": self.name,
                    "romversion": "1.0.0",
                    "newEncryptMode": 1,
                }
            )
        if "misystem/status" in path and self.token and self.token in path:
            return json.dumps({"code": 0, "upTime": "100.0", "hardware": {"mac": self.mac.upper()}})
        return json.dumps({"code": 401})

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        if request.kind == "logout":
            check_path(request.path, allow_logout=True)
            self.token = None
            self.logouts += 1
            return "{}"
        fields = dict(request.fields)
        self.logins += 1
        expected = password_hash(self.password, fields["nonce"], sha256=True)
        if fields.get("password") == expected:
            self.token = "tok123"
            return json.dumps({"code": 0, "token": self.token})
        return json.dumps({"code": 401})
