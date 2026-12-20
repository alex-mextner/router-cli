"""DHCP: the DISCOVER we send, the OFFERs we read, the privilege-degradation path, leases."""

from __future__ import annotations

import errno
import ipaddress
import socket
import struct
from datetime import timedelta

import pytest
from diag_helpers import (
    DHCP_SERVER,
    FOREIGN_GATEWAY,
    FOREIGN_IP,
    GATEWAY,
    IFACE,
    LOCAL_IP,
    LOCAL_MAC,
    FakeClock,
    at,
    nm_new_lease,
)

from router_cli.diagnostics import dhcp, journal

MAC = bytes.fromhex(LOCAL_MAC.replace(":", ""))
COOKIE = bytes.fromhex("63825363")


# ── an independent encoder for the replies a server would send ───────────────
def options_of(packet: bytes) -> dict[int, bytes]:
    assert packet[236:240] == COOKIE
    found: dict[int, bytes] = {}
    i = 240
    while i < len(packet) and packet[i] != 255:
        if packet[i] == 0:
            i += 1
            continue
        found[packet[i]] = packet[i + 2 : i + 2 + packet[i + 1]]
        i += 2 + packet[i + 1]
    return found


def offer_packet(
    xid: int,
    *,
    mac: bytes = MAC,
    server: str = DHCP_SERVER,
    yiaddr: str = LOCAL_IP,
    mask: str | None = "255.255.255.0",
    routers: tuple[str, ...] = (GATEWAY,),
    dns: tuple[str, ...] = (GATEWAY, "1.1.1.1"),
    lease_s: int | None = 3600,
    message_type: int = 2,
    domain: str | None = "lan",
) -> bytes:
    head = struct.pack("!BBBBIHH4s4s4s4s16s", 2, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4,
                       socket.inet_aton(yiaddr), socket.inet_aton(server), b"\0" * 4,
                       mac.ljust(16, b"\0"))  # fmt: skip
    body = head + b"\0" * 192 + COOKIE
    opts = bytes([53, 1, message_type])
    if mask:
        opts += bytes([1, 4]) + socket.inet_aton(mask)
    if routers:
        opts += bytes([3, 4 * len(routers)]) + b"".join(socket.inet_aton(r) for r in routers)
    if dns:
        opts += bytes([6, 4 * len(dns)]) + b"".join(socket.inet_aton(d) for d in dns)
    if domain:
        opts += bytes([15, len(domain)]) + domain.encode()
    if lease_s is not None:
        opts += bytes([51, 4]) + struct.pack("!I", lease_s)
    opts += bytes([54, 4]) + socket.inet_aton(server) + bytes([255])
    return body + opts


# ── DISCOVER ─────────────────────────────────────────────────────────────────
def test_discover_is_a_broadcast_discover_and_nothing_else() -> None:
    packet = dhcp.encode_discover(0x1A2B3C4D, MAC)
    op, htype, hlen, hops, xid, secs, flags = struct.unpack("!BBBBIHH", packet[:12])
    assert (op, htype, hlen, hops, xid, secs) == (1, 1, 6, 0, 0x1A2B3C4D, 0)
    assert flags == 0x8000  # ask for broadcast replies: no address is configured for unicast
    assert packet[12:28] == b"\0" * 16  # ciaddr, yiaddr, siaddr, giaddr: all unset
    assert packet[28:34] == MAC and packet[34:44] == b"\0" * 10
    assert len(packet) >= 300
    options = options_of(packet)
    assert options[53] == b"\x01"  # DHCPDISCOVER
    assert options[61] == b"\x01" + MAC
    assert 50 not in options and 54 not in options  # no requested address, no chosen server
    assert set(options[55]) >= {1, 3, 6, 51, 54}


def test_discover_can_carry_a_hostname() -> None:
    assert options_of(dhcp.encode_discover(1, MAC, hostname="probe"))[12] == b"probe"


# ── OFFER ────────────────────────────────────────────────────────────────────
def test_offer_is_decoded_with_every_field_a_diagnosis_needs() -> None:
    offer = dhcp.decode_reply(offer_packet(77), xid=77, mac=MAC, source=DHCP_SERVER)
    assert offer is not None
    assert offer.source == DHCP_SERVER and offer.server_id == DHCP_SERVER
    assert offer.offered_ip == LOCAL_IP and offer.subnet_mask == "255.255.255.0"
    assert offer.routers == (GATEWAY,) and offer.dns == (GATEWAY, "1.1.1.1")
    assert offer.lease_s == 3600 and offer.domain == "lan"
    assert offer.network == ipaddress.ip_network("192.0.2.0/24")


def test_replies_that_are_not_an_offer_for_this_probe_are_ignored() -> None:
    good = offer_packet(77)
    assert dhcp.decode_reply(good, xid=78, mac=MAC, source="192.0.2.9") is None  # other xid
    other_mac = offer_packet(77, mac=bytes.fromhex("020000000099"))
    assert dhcp.decode_reply(other_mac, xid=77, mac=MAC, source="192.0.2.9") is None
    for kind in (5, 6, 3):  # ACK, NAK, REQUEST are not offers
        packet = offer_packet(77, message_type=kind)
        assert dhcp.decode_reply(packet, xid=77, mac=MAC, source="192.0.2.9") is None
    request = bytearray(good)
    request[0] = 1  # a client's packet, not a server's
    assert dhcp.decode_reply(bytes(request), xid=77, mac=MAC, source="192.0.2.9") is None


def test_malformed_replies_do_not_crash_the_decoder() -> None:
    good = offer_packet(77)
    assert dhcp.decode_reply(b"", xid=77, mac=MAC, source="x") is None
    assert dhcp.decode_reply(good[:100], xid=77, mac=MAC, source="x") is None
    cookie = bytearray(good)
    cookie[236:240] = b"\0\0\0\0"
    assert dhcp.decode_reply(bytes(cookie), xid=77, mac=MAC, source="x") is None
    # an option whose length runs past the end of the packet
    cut = good[:240] + bytes([53, 1, 2, 6, 40, 1, 2])
    offer = dhcp.decode_reply(cut, xid=77, mac=MAC, source="192.0.2.9")
    assert offer is not None and offer.dns == () and offer.server_id is None


def test_an_offer_without_a_server_identifier_falls_back_to_its_source() -> None:
    packet = bytearray(offer_packet(5))
    # drop option 54 by turning it into padding
    index = bytes(packet).rindex(bytes([54, 4]))
    packet[index : index + 6] = b"\0" * 6
    offer = dhcp.decode_reply(bytes(packet), xid=5, mac=MAC, source="192.0.2.77")
    assert offer is not None and offer.server_id is None
    assert offer.who == "192.0.2.77"


def test_an_offer_with_no_mask_has_no_network() -> None:
    offer = dhcp.decode_reply(offer_packet(1, mask=None), xid=1, mac=MAC, source="192.0.2.9")
    assert offer is not None and offer.network is None


# ── the probe ────────────────────────────────────────────────────────────────
class FakeSocket:
    def __init__(self, clock: FakeClock, replies: list[tuple[bytes, str]] | None = None) -> None:
        self.clock = clock
        self.replies = list(replies or [])
        self.options: list[tuple[int, int, object]] = []
        self.bound: tuple[str, int] | None = None
        self.sent: list[tuple[bytes, tuple[str, int]]] = []
        self.timeout = 0.0
        self.closed = False
        self.fail_on: dict[str, OSError] = {}

    def _maybe_fail(self, step: str) -> None:
        if step in self.fail_on:
            raise self.fail_on[step]

    def setsockopt(self, level: int, option: int, value: int | bytes, /) -> None:
        if option == getattr(socket, "SO_BINDTODEVICE", 25):
            self._maybe_fail("bindtodevice")
        self.options.append((level, option, value))

    def bind(self, address: tuple[str, int], /) -> None:
        self._maybe_fail("bind")
        self.bound = address

    def settimeout(self, value: float | None, /) -> None:
        self.timeout = value or 0.0

    def sendto(self, data: bytes, address: tuple[str, int], /) -> int:
        self._maybe_fail("sendto")
        self.sent.append((data, address))
        return len(data)

    def recvfrom(self, size: int, /) -> tuple[bytes, tuple[str, int]]:
        if self.sent and self.replies:
            data, source = self.replies.pop(0)
            return data, (source, 67)
        self.clock.sleep(self.timeout)
        raise TimeoutError

    def close(self) -> None:
        self.closed = True


def run_probe(sock: FakeSocket, clock: FakeClock, **kwargs: object) -> dhcp.ProbeResult:
    return dhcp.probe(
        IFACE,
        MAC,
        xid=0x1234,
        socket_factory=lambda: sock,
        monotonic=clock.monotonic,
        **kwargs,  # type: ignore[arg-type]
    )


def test_probe_collects_offers_from_every_server_and_sends_only_discovers() -> None:
    clock = FakeClock()
    sock = FakeSocket(
        clock,
        [
            (offer_packet(0x1234, server=DHCP_SERVER), DHCP_SERVER),
            (
                offer_packet(
                    0x1234,
                    server=FOREIGN_GATEWAY,
                    yiaddr=FOREIGN_IP,
                    routers=(FOREIGN_GATEWAY,),
                    dns=(FOREIGN_GATEWAY,),
                ),
                FOREIGN_GATEWAY,
            ),
            (offer_packet(0x1234, server=DHCP_SERVER), DHCP_SERVER),  # the same server twice
            (offer_packet(0x9999, server="192.0.2.200"), "192.0.2.200"),  # someone else's xid
        ],
    )
    result = run_probe(sock, clock)
    assert result.status == "ok" and result.reason == ""
    assert [o.who for o in result.offers] == [DHCP_SERVER, FOREIGN_GATEWAY]
    assert result.offers[1].offered_ip == FOREIGN_IP
    # what was sent: DISCOVERs only, to the limited broadcast, on port 67, twice
    assert result.sent == 2 and len(sock.sent) == 2
    for data, address in sock.sent:
        assert address == ("255.255.255.255", 67)
        assert options_of(data)[53] == b"\x01"
    assert sock.bound == ("0.0.0.0", 68)
    assert (socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25), IFACE.encode() + b"\0") in (
        sock.options
    )
    assert (socket.SOL_SOCKET, socket.SO_BROADCAST, 1) in sock.options
    assert sock.closed
    # it waited out the window so a slow server still counts
    assert clock.current - at(17, 21, 0) >= timedelta(seconds=4)


def test_probe_with_no_server_answering_is_ok_with_no_offers() -> None:
    clock = FakeClock()
    result = run_probe(FakeSocket(clock), clock, window_s=3.0)
    assert result.status == "ok" and result.offers == ()


@pytest.mark.parametrize(
    ("step", "error", "reason", "hint"),
    [
        ("bind", PermissionError(errno.EACCES, "denied"), "port 68", "CAP_NET_BIND_SERVICE"),
        ("bind", OSError(errno.EADDRINUSE, "in use"), "already in use", "DHCP client"),
        (
            "bindtodevice",
            PermissionError(errno.EPERM, "no"),
            "bind the socket to eth0",
            "CAP_NET_RAW",
        ),
        ("bindtodevice", OSError(errno.ENODEV, "no device"), "no such interface", "eth0"),
        ("sendto", OSError(errno.ENETUNREACH, "unreachable"), "could not send", "link"),
    ],
)
def test_probe_degrades_with_a_reason_instead_of_raising(
    step: str, error: OSError, reason: str, hint: str
) -> None:
    clock = FakeClock()
    sock = FakeSocket(clock)
    sock.fail_on[step] = error
    result = run_probe(sock, clock)
    assert result.status == "unavailable" and result.offers == ()
    assert reason in result.reason
    assert hint in result.hint
    assert sock.closed


def test_probe_degrades_when_no_socket_can_be_made() -> None:
    clock = FakeClock()

    def refuse() -> FakeSocket:
        raise OSError(errno.EMFILE, "too many open files")

    result = dhcp.probe(IFACE, MAC, socket_factory=refuse, monotonic=clock.monotonic)
    assert result.status == "unavailable" and "too many open files" in result.reason


def test_probe_never_configures_anything() -> None:
    """Only setsockopt/bind/sendto/recvfrom/close: no ioctl, no address, no REQUEST."""
    clock = FakeClock()
    sock = FakeSocket(clock, [(offer_packet(0x1234), DHCP_SERVER)])
    run_probe(sock, clock)
    assert all(options_of(data)[53] == b"\x01" for data, _ in sock.sent)


# ── what the journal says about leases ───────────────────────────────────────
def leases(*specs: tuple[object, str]) -> list[journal.LeaseEvent]:
    lines: list[journal.JournalLine] = []
    for moment, address in specs:
        for raw in nm_new_lease(moment, address, acd_pending=False):  # type: ignore[arg-type]
            parsed = journal.parse_line(raw)
            assert parsed is not None
            lines.append(parsed)
    return journal.parse_leases(lines, IFACE)


HOME = ipaddress.ip_network("192.0.2.0/24")


def test_the_busiest_subnet_is_home_and_the_rest_is_foreign() -> None:
    spec = [(at(16, h, 0, 0), LOCAL_IP) for h in range(1, 18)]
    spec += [(at(16, 18, 25, 16), FOREIGN_IP), (at(16, 18, 33, 37), FOREIGN_IP)]
    spec += [(at(16, 19, 0, 0), LOCAL_IP)]
    result = dhcp.analyse_leases(leases(*spec), HOME)
    assert result.reference == HOME and result.total == 20
    (run,) = result.foreign
    assert run.address == FOREIGN_IP and len(run.leases) == 2
    assert run.network == ipaddress.ip_network("198.51.100.0/24")
    assert run.first == at(16, 18, 25, 16.12) and run.last == at(16, 18, 33, 37.12)
    assert not result.ambiguous


def test_when_the_foreign_network_is_current_it_is_still_the_foreign_one() -> None:
    spec = [(at(16, h, 0, 0), LOCAL_IP) for h in range(1, 18)]
    spec += [(at(16, 18, 25, 16), FOREIGN_IP)]
    foreign = ipaddress.ip_network("198.51.100.0/24")
    result = dhcp.analyse_leases(leases(*spec), foreign)  # the host is on it right now
    assert result.reference == HOME
    (run,) = result.foreign
    assert run.address == FOREIGN_IP


def test_two_networks_of_equal_weight_are_ambiguous_not_foreign() -> None:
    spec = [(at(16, 1, 0, 0), LOCAL_IP), (at(16, 2, 0, 0), FOREIGN_IP)]
    result = dhcp.analyse_leases(leases(*spec), None)
    assert result.ambiguous and result.foreign == ()


def test_a_wider_home_network_covers_addresses_a_slash_24_would_call_foreign() -> None:
    wide = ipaddress.ip_network("192.168.0.0/16")
    spec = [(at(16, h, 0, 0), "192.168.0.56") for h in range(1, 10)]
    spec += [(at(16, 11, 0, 0), "192.168.31.68")]
    result = dhcp.analyse_leases(leases(*spec), wide)
    assert result.foreign == ()


def test_lease_servers_are_counted_where_the_log_names_them() -> None:
    from diag_helpers import HOST, stamp

    def line(server: str, address: str, minute: int) -> str:
        return (
            f"{stamp(at(16, 3, minute, 0))} {HOST} systemd-networkd[7]: eth0: DHCPv4 address "
            f"{address}/24, gateway {server} acquired from {server}"
        )

    parsed = [
        journal.parse_line(x)
        for x in (
            line(DHCP_SERVER, LOCAL_IP, 1),
            line(DHCP_SERVER, LOCAL_IP, 2),
            line(FOREIGN_GATEWAY, FOREIGN_IP, 3),
        )
    ]
    found = journal.parse_leases([p for p in parsed if p is not None], IFACE)
    result = dhcp.analyse_leases(found, HOME)
    assert result.servers == {DHCP_SERVER: 2, FOREIGN_GATEWAY: 1}


def test_no_leases_no_analysis() -> None:
    result = dhcp.analyse_leases([], HOME)
    assert result.total == 0 and result.foreign == () and result.reference == HOME
