"""dhcp — who hands out addresses on this LAN, from the wire and from the journal.

THE PROBE
    One DHCPDISCOVER is broadcast on the LAN interface and every OFFER that comes back inside
    a short window is decoded. Two servers answering is how a second router in the wrong
    mode shows itself (the kind that gives clients an address in its own factory subnet and
    no way out). The probe sends DISCOVER only: it never sends a REQUEST, never accepts an
    offer, and never configures an address, a route or the interface. (A server may hold the
    address it offered for a minute or so, as it does for any client that asks.) It uses this
    host's own MAC as the client hardware address, so the offer a server makes is the one it
    would make to this host.

    A client's UDP port 68 and, on kernels before 5.7, binding a socket to a device are
    privileged. Without the privilege the probe degrades to ``unavailable`` with the reason
    and how to give it; nothing is retried and nothing escalates.

THE JOURNAL
    :func:`analyse_leases` reads the leases the host took (see :mod:`.journal`): the busiest
    subnet is home, a lease in another one was handed out by something that is not the
    usual DHCP server. A host that spent half its time on each of two networks (a laptop that
    moved) is called ambiguous rather than foreign.
"""

from __future__ import annotations

import errno
import ipaddress
import random
import socket
import struct
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from .journal import LeaseEvent

SERVER_PORT = 67
CLIENT_PORT = 68
BROADCAST = "255.255.255.255"
COOKIE = bytes.fromhex("63825363")
MIN_PACKET = 300  # BOOTP minimum, which some servers insist on
OPT_MESSAGE_TYPE = 53
DHCPDISCOVER = 1
DHCPOFFER = 2
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
# what we ask a server to include: mask, router, DNS, domain, broadcast, lease time, server id
PARAMETER_REQUEST = bytes([1, 3, 6, 15, 28, 51, 54])
PROBE_WINDOW_S = 4.0
PROBE_ATTEMPTS = 2  # a broadcast can be lost; the second DISCOVER is half way through the window
MAJORITY = 0.6  # a subnet needs this share of the leases to be called "home"


def encode_discover(xid: int, mac: bytes, *, hostname: str | None = None) -> bytes:
    """A broadcast DHCPDISCOVER from hardware address ``mac``."""
    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s",
        1,  # BOOTREQUEST
        1,  # Ethernet
        6,
        0,
        xid,
        0,
        0x8000,  # broadcast flag: no address is configured to unicast the offer to
        b"\0" * 4,
        b"\0" * 4,
        b"\0" * 4,
        b"\0" * 4,
        mac.ljust(16, b"\0"),
    )
    options = bytes([OPT_MESSAGE_TYPE, 1, DHCPDISCOVER])
    options += bytes([61, 1 + len(mac), 1]) + mac
    if hostname:
        options += bytes([12, len(hostname)]) + hostname.encode("ascii", "replace")
    options += bytes([55, len(PARAMETER_REQUEST)]) + PARAMETER_REQUEST + bytes([255])
    packet = header + b"\0" * 192 + COOKIE + options  # sname (64) + file (128)
    return packet.ljust(MIN_PACKET, b"\0")


@dataclass(frozen=True)
class DhcpOffer:
    source: str  # where the datagram came from
    server_id: str | None  # option 54
    offered_ip: str
    subnet_mask: str | None
    routers: tuple[str, ...]
    dns: tuple[str, ...]
    lease_s: int | None
    domain: str | None

    @property
    def who(self) -> str:
        """How to name the server: its identifier, else where it answered from."""
        return self.server_id or self.source

    @property
    def network(self) -> ipaddress.IPv4Network | None:
        if not self.subnet_mask:
            return None
        try:
            return ipaddress.IPv4Network(f"{self.offered_ip}/{self.subnet_mask}", strict=False)
        except ValueError:
            return None


def _addresses(value: bytes) -> tuple[str, ...]:
    return tuple(
        socket.inet_ntoa(value[i : i + 4]) for i in range(0, len(value) - len(value) % 4, 4)
    )


def _options(data: bytes) -> dict[int, bytes] | None:
    """The options of a BOOTP packet; None when the cookie is wrong. A truncated option ends
    the list (what was read before it stands)."""
    if len(data) < 240 or data[236:240] != COOKIE:
        return None
    found: dict[int, bytes] = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data) or i + 2 + data[i + 1] > len(data):
            break
        found[code] = data[i + 2 : i + 2 + data[i + 1]]
        i += 2 + data[i + 1]
    return found


def decode_reply(data: bytes, *, xid: int, mac: bytes, source: str) -> DhcpOffer | None:
    """The OFFER in ``data`` if it answers a DISCOVER with this ``xid`` from ``mac``."""
    options = _options(data)
    if options is None or data[0] != 2:  # BOOTREPLY
        return None
    if struct.unpack("!I", data[4:8])[0] != xid or data[28 : 28 + len(mac)] != mac:
        return None
    if options.get(OPT_MESSAGE_TYPE) != bytes([DHCPOFFER]):
        return None
    mask = options.get(1)
    server = options.get(54)
    lease = options.get(51)
    domain = options.get(15)
    return DhcpOffer(
        source=source,
        server_id=socket.inet_ntoa(server[:4]) if server and len(server) >= 4 else None,
        offered_ip=socket.inet_ntoa(data[16:20]),
        subnet_mask=socket.inet_ntoa(mask[:4]) if mask and len(mask) >= 4 else None,
        routers=_addresses(options.get(3, b"")),
        dns=_addresses(options.get(6, b"")),
        lease_s=struct.unpack("!I", lease[:4])[0] if lease and len(lease) >= 4 else None,
        domain=domain.decode("ascii", "replace") if domain else None,
    )


class DatagramSocket(Protocol):
    """The slice of a UDP socket the probe uses (a fake stands in for it in tests)."""

    def setsockopt(self, level: int, option: int, value: int | bytes, /) -> None: ...

    def bind(self, address: tuple[str, int], /) -> None: ...

    def settimeout(self, value: float | None, /) -> None: ...

    def sendto(self, data: bytes, address: tuple[str, int], /) -> int: ...

    def recvfrom(self, size: int, /) -> tuple[bytes, tuple[str, int]]: ...

    def close(self) -> None: ...


def _udp_socket() -> DatagramSocket:
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


@dataclass(frozen=True)
class ProbeResult:
    status: Literal["ok", "unavailable"]
    offers: tuple[DhcpOffer, ...] = ()  # one per server, in the order they answered
    reason: str = ""  # why the probe could not run
    hint: str = ""  # how to let it
    sent: int = 0  # DISCOVERs sent


def _unavailable(reason: str, hint: str, sent: int = 0) -> ProbeResult:
    return ProbeResult("unavailable", (), reason, hint, sent)


def _setup_failure(iface: str, step: str, exc: OSError) -> ProbeResult:
    code = exc.errno
    if step == "bind":
        if isinstance(exc, PermissionError) or code in (errno.EACCES, errno.EPERM):
            return _unavailable(
                "a DHCP client listens on UDP port 68, and this user may not bind it",
                "run it once as root (for example `sudo -E router diagnose`) or give the "
                "interpreter CAP_NET_BIND_SERVICE; --no-active skips the probe",
            )
        if code == errno.EADDRINUSE:
            return _unavailable(
                "UDP port 68 is already in use: a DHCP client on this host holds it",
                "stop the DHCP client (dhclient, udhcpc) for the length of the probe, or use the "
                "journal analysis alone (--no-active skips the probe)",
            )
    if step == "device":
        if code == errno.ENODEV:
            return _unavailable(
                f"no such interface: {iface}", f"check the name with `ip link`; --iface {iface}"
            )
        if isinstance(exc, PermissionError) or code in (errno.EACCES, errno.EPERM):
            return _unavailable(
                f"this kernel does not let this user bind the socket to {iface}",
                "run it once as root or give the interpreter CAP_NET_RAW "
                "(kernels from 5.7 allow it unprivileged)",
            )
    return _unavailable(f"could not set up the probe socket ({step}): {exc.strerror or exc}", "")


def probe(
    iface: str,
    mac: bytes,
    *,
    window_s: float = PROBE_WINDOW_S,
    attempts: int = PROBE_ATTEMPTS,
    xid: int | None = None,
    hostname: str | None = None,
    socket_factory: Callable[[], DatagramSocket] = _udp_socket,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProbeResult:
    """Broadcast DHCPDISCOVER on ``iface`` and collect the OFFERs. Never raises."""
    try:
        sock = socket_factory()
    except OSError as exc:
        return _unavailable(f"could not open a UDP socket: {exc.strerror or exc}", "")
    try:
        return _run(sock, iface, mac, window_s, attempts, xid, hostname, monotonic)
    finally:
        sock.close()


def _open(sock: DatagramSocket, iface: str) -> ProbeResult | None:
    """Prepare the socket; the failure (never an exception) if that is not allowed."""
    step = "options"
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        step = "device"
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode() + b"\0")
        step = "bind"
        sock.bind(("0.0.0.0", CLIENT_PORT))
    except OSError as exc:
        return _setup_failure(iface, step, exc)
    return None


def _send_due(
    sock: DatagramSocket, packet: bytes, due: list[float], sent: int, now: float
) -> tuple[int, OSError | None]:
    """Send every DISCOVER whose time has come; how many are out, and why one could not go."""
    while sent < len(due) and now >= due[sent]:
        try:
            sock.sendto(packet, (BROADCAST, SERVER_PORT))
        except OSError as exc:
            return sent, exc
        sent += 1
    return sent, None


def _receive(
    sock: DatagramSocket, ident: int, mac: bytes
) -> tuple[DhcpOffer | None, OSError | None]:
    try:
        data, address = sock.recvfrom(2048)
    except TimeoutError:
        return None, None
    except OSError as exc:
        return None, exc
    return decode_reply(data, xid=ident, mac=mac, source=address[0]), None


def _converse(
    sock: DatagramSocket,
    iface: str,
    mac: bytes,
    ident: int,
    packet: bytes,
    window_s: float,
    attempts: int,
    monotonic: Callable[[], float],
) -> ProbeResult:
    start = monotonic()
    deadline = start + window_s
    due = [start + k * window_s / attempts for k in range(attempts)]
    offers: dict[str, DhcpOffer] = {}
    sent = 0
    while True:
        now = monotonic()
        sent, send_error = _send_due(sock, packet, due, sent, now)
        if send_error is not None:
            reason = send_error.strerror or send_error
            return _unavailable(
                f"could not send the DISCOVER on {iface}: {reason}",
                "check the link is up and the interface has an address",
                sent,
            )
        if now >= deadline:
            return ProbeResult("ok", tuple(offers.values()), sent=sent)
        wake = min(deadline, due[sent]) if sent < attempts else deadline
        sock.settimeout(max(0.01, wake - now))
        offer, error = _receive(sock, ident, mac)
        if error is not None:
            return _unavailable(f"receiving failed: {error.strerror or error}", "", sent)
        if offer is not None:
            offers.setdefault(offer.who, offer)


def _run(
    sock: DatagramSocket,
    iface: str,
    mac: bytes,
    window_s: float,
    attempts: int,
    xid: int | None,
    hostname: str | None,
    monotonic: Callable[[], float],
) -> ProbeResult:
    failure = _open(sock, iface)
    if failure is not None:
        return failure
    ident = random.getrandbits(32) if xid is None else xid
    packet = encode_discover(ident, mac, hostname=hostname)
    return _converse(sock, iface, mac, ident, packet, window_s, attempts, monotonic)


@dataclass(frozen=True)
class ForeignRun:
    """Leases at one address outside the home network."""

    address: str
    network: ipaddress.IPv4Network  # the home-sized guess: /24 unless a wider one is known
    leases: tuple[LeaseEvent, ...]

    @property
    def first(self) -> datetime:
        return self.leases[0].at

    @property
    def last(self) -> datetime:
        return self.leases[-1].at


@dataclass(frozen=True)
class LeaseAnalysis:
    reference: ipaddress.IPv4Network | None  # the network most leases were in
    total: int
    foreign: tuple[ForeignRun, ...]
    servers: dict[str, int]  # server identifier -> leases that named it
    ambiguous: bool  # no network had a clear majority: nothing is called foreign


def analyse_leases(
    leases: Sequence[LeaseEvent], current: ipaddress.IPv4Network | None
) -> LeaseAnalysis:
    """Which networks the host's leases came from. ``current`` is the network the interface
    is on now (any lease inside it counts as one network, however wide)."""
    ordered = sorted(leases, key=lambda lease: lease.at)

    def home_of(address: str) -> ipaddress.IPv4Network | None:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return None
        if current is not None and ip in current:
            return current
        return ipaddress.IPv4Network(f"{ip}/24", strict=False)

    keyed = [(lease, home_of(lease.address)) for lease in ordered]
    counts = Counter(net for _, net in keyed if net is not None)
    servers = Counter(lease.server for lease in ordered if lease.server)
    if not counts:
        return LeaseAnalysis(current, 0, (), dict(servers), False)
    top = max(counts.items(), key=lambda item: (item[1], item[0] == current))
    reference, share = top[0], top[1] / sum(counts.values())
    if share < MAJORITY and len(counts) > 1:
        return LeaseAnalysis(reference, sum(counts.values()), (), dict(servers), True)
    by_address: dict[str, list[LeaseEvent]] = {}
    nets: dict[str, ipaddress.IPv4Network] = {}
    for lease, net in keyed:
        if net is not None and net != reference:
            by_address.setdefault(lease.address, []).append(lease)
            nets[lease.address] = net
    foreign = tuple(
        ForeignRun(address, nets[address], tuple(runs)) for address, runs in by_address.items()
    )
    return LeaseAnalysis(reference, sum(counts.values()), foreign, dict(servers), False)
