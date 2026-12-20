"""probes — what diagnostics puts on the wire: ICMP echo bursts and DNS queries.

ICMP goes through an unprivileged "ping socket" (``SOCK_DGRAM``/``IPPROTO_ICMP``, allowed by
``net.ipv4.ping_group_range``), the same mechanism ``lan.sweep`` uses; where the kernel
refuses one, the ``ping`` program (which carries its own privilege) does the same job.

A burst is bounded and polite: ``count`` echoes, ``interval`` apart, then a short wait for
stragglers. Pointed at the default gateway that is a few seconds of ICMP, once per run —
nothing here polls.

``on_link=True`` asks the kernel to treat the target as directly attached to ``iface``
(``SO_BINDTODEVICE`` + ``SO_DONTROUTE``, what ``ping -r -I`` does): it ARPs for the address
instead of sending it to the gateway. That is how a device on this wire that answers on an
address outside this LAN's subnet (a factory-default router) can be seen at all.

DNS is a plain UDP query for an A record straight to one server, so a resolver is judged on
its own rather than through the system's fallbacks.
"""

from __future__ import annotations

import errno
import math
import random
import re
import select
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .system import System

PAYLOAD = b"router-cli diagnose"
MIN_PING_INTERVAL_S = 0.2  # what the ping program allows an unprivileged user


# ── ICMP ─────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class PingStats:
    target: str
    sent: int
    received: int
    rtts_ms: tuple[float, ...] = ()
    error: str | None = None  # the first thing that went wrong ("host unreachable", ...)

    @property
    def alive(self) -> bool:
        return self.received > 0

    @property
    def loss_pct(self) -> float:
        return 100.0 * (self.sent - self.received) / self.sent if self.sent else 0.0

    @property
    def min_ms(self) -> float | None:
        return min(self.rtts_ms) if self.rtts_ms else None

    @property
    def max_ms(self) -> float | None:
        return max(self.rtts_ms) if self.rtts_ms else None

    @property
    def avg_ms(self) -> float | None:
        return sum(self.rtts_ms) / len(self.rtts_ms) if self.rtts_ms else None

    @property
    def p95_ms(self) -> float | None:
        """Nearest-rank 95th percentile."""
        if not self.rtts_ms:
            return None
        ordered = sorted(self.rtts_ms)
        return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def echo_request(seq: int) -> bytes:
    # SYNC: the same wire format as lan.sweep._echo_request; the kernel fills in the id of a
    # ping socket, and this one carries the sequence number the reply is matched by.
    header = struct.pack("!BBHHH", 8, 0, 0, 0, seq)
    return struct.pack("!BBHHH", 8, 0, _checksum(header + PAYLOAD), 0, seq) + PAYLOAD


def _ping_socket(iface: str | None, on_link: bool) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    try:
        if iface:
            sock.setsockopt(
                socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25), iface.encode() + b"\0"
            )
        if on_link:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
    except OSError:
        sock.close()
        raise
    return sock


_ERRORS = {
    errno.EHOSTUNREACH: "host unreachable",
    errno.ENETUNREACH: "network unreachable",
    errno.ECONNREFUSED: "refused",
    errno.EPERM: "blocked by a local firewall",
    errno.EACCES: "blocked by a local firewall",
}


def _describe(exc: OSError) -> str:
    return _ERRORS.get(exc.errno or 0) or exc.strerror or str(exc)


def icmp_burst(
    target: str,
    *,
    system: System,
    count: int = 10,
    interval: float = 0.2,
    timeout: float = 1.0,
    iface: str | None = None,
    on_link: bool = False,
) -> PingStats:
    """``count`` echo requests to ``target``, ``interval`` apart; RTTs of the replies."""
    try:
        sock = _ping_socket(iface, on_link)
    except OSError:
        return _ping_program(target, system, count, interval, timeout, iface, on_link)
    try:
        return _burst(sock, target, count, interval, timeout)
    finally:
        sock.close()


def _burst(
    sock: socket.socket, target: str, count: int, interval: float, timeout: float
) -> PingStats:
    sent_at: dict[int, float] = {}
    rtts: dict[int, float] = {}
    first_error: str | None = None

    def listen(until: float) -> None:
        nonlocal first_error
        while (remaining := until - time.monotonic()) > 0:
            ready, _, _ = select.select([sock], [], [], remaining)
            if not ready:
                return
            try:
                data, address = sock.recvfrom(1024)
            except OSError as exc:  # an ICMP error for one of our probes
                first_error = first_error or _describe(exc)
                continue
            if len(data) < 8 or data[0] != 0 or address[0] != target:
                continue
            seq = struct.unpack("!H", data[6:8])[0]
            if seq in sent_at and seq not in rtts:
                rtts[seq] = (time.monotonic() - sent_at[seq]) * 1000.0

    start = time.monotonic()
    for seq in range(count):
        listen(start + seq * interval)
        try:
            sock.sendto(echo_request(seq), (target, 0))
        except OSError as exc:
            first_error = first_error or _describe(exc)
            continue
        sent_at[seq] = time.monotonic()
    listen(time.monotonic() + timeout)
    ordered = tuple(rtts[s] for s in sorted(rtts))
    return PingStats(target, count, len(rtts), ordered, first_error if not rtts else None)


_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
_REPLY = re.compile(r"time[=<]([\d.]+) ?ms")


def _ping_program(
    target: str,
    system: System,
    count: int,
    interval: float,
    timeout: float,
    iface: str | None,
    on_link: bool,
) -> PingStats:
    argv = [
        "ping",
        "-n",
        "-c",
        str(count),
        "-i",
        f"{max(interval, MIN_PING_INTERVAL_S):g}",
        "-W",
        str(max(1, math.ceil(timeout))),
    ]
    if iface:
        argv += ["-I", iface]
    if on_link:
        argv.append("-r")
    result = system.run([*argv, target], count * max(interval, MIN_PING_INTERVAL_S) + timeout + 5)
    if result.rc == 127:
        return PingStats(target, 0, 0, (), "no ICMP socket is allowed and `ping` is not installed")
    summary = _SUMMARY.search(result.out)
    if summary is None:
        message = next((ln for ln in result.err.splitlines() if ln.strip()), "ping failed")
        return PingStats(target, 0, 0, (), message.strip())
    rtts = tuple(float(m.group(1)) for m in _REPLY.finditer(result.out))
    return PingStats(target, int(summary[1]), int(summary[2]), rtts)


# ── DNS ──────────────────────────────────────────────────────────────────────
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


@dataclass(frozen=True)
class DnsAnswer:
    server: str
    name: str
    ok: bool  # NOERROR with at least one answer
    rtt_ms: float | None  # None: nothing came back
    rcode: int | None = None
    answers: int = 0
    error: str | None = None  # "timeout", "SERVFAIL", ...


def encode_query(ident: int, name: str) -> bytes:
    """A recursive A query for ``name``."""
    labels = b"".join(
        bytes([len(label)]) + label.encode("idna") for label in name.rstrip(".").split(".")
    )
    return (
        struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
        + labels
        + b"\0"
        + struct.pack("!HH", 1, 1)
    )


def decode_response(data: bytes, ident: int) -> tuple[int, int] | None:
    """(rcode, answer count) of a response to query ``ident``; None for anything else."""
    if len(data) < 12:
        return None
    got, flags, _questions, answers = struct.unpack("!HHHH", data[:8])
    if got != ident or not flags & 0x8000:
        return None
    return flags & 0xF, answers


class DnsSocket(Protocol):
    def settimeout(self, value: float | None, /) -> None: ...

    def connect(self, address: tuple[str, int], /) -> None: ...

    def send(self, data: bytes, /) -> int: ...

    def recv(self, size: int, /) -> bytes: ...

    def close(self) -> None: ...


def _dns_socket() -> DnsSocket:
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def _classify(server: str, name: str, decoded: tuple[int, int], elapsed_ms: float) -> DnsAnswer:
    rcode, answers = decoded
    ok = rcode == 0 and answers > 0
    if ok:
        return DnsAnswer(server, name, True, elapsed_ms, rcode, answers)
    error = RCODES.get(rcode, f"rcode {rcode}") if rcode else "no answer"
    return DnsAnswer(server, name, False, elapsed_ms, rcode, answers, error)


def _ask(
    sock: DnsSocket,
    server: str,
    name: str,
    query_id: int,
    timeout: float,
    monotonic: Callable[[], float],
) -> DnsAnswer:
    sock.settimeout(timeout)
    sock.connect((server, 53))  # connected, so an ICMP "port unreachable" surfaces as an error
    started = monotonic()
    sock.send(encode_query(query_id, name))
    while True:
        data = sock.recv(2048)
        elapsed_ms = (monotonic() - started) * 1000.0
        decoded = decode_response(data, query_id)
        if decoded is not None:
            return _classify(server, name, decoded, elapsed_ms)
        if elapsed_ms >= timeout * 1000.0:  # only stray datagrams (late answers) all that time
            return DnsAnswer(server, name, False, None, error="timeout")


def dns_query(
    server: str,
    name: str,
    *,
    timeout: float = 2.0,
    socket_factory: Callable[[], DnsSocket] = _dns_socket,
    monotonic: Callable[[], float] = time.monotonic,
    ident: int | None = None,
) -> DnsAnswer:
    """Ask ``server`` for the A record of ``name`` and time the answer. Never raises."""
    query_id = random.getrandbits(16) if ident is None else ident
    try:
        sock = socket_factory()
    except OSError as exc:
        return DnsAnswer(server, name, False, None, error=_describe(exc))
    try:
        return _ask(sock, server, name, query_id, timeout, monotonic)
    except TimeoutError:
        return DnsAnswer(server, name, False, None, error="timeout")
    except OSError as exc:
        return DnsAnswer(server, name, False, None, error=_describe(exc))
    finally:
        sock.close()
