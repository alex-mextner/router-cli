"""ICMP and DNS probes: wire formats, statistics, the ping-program fallback, failures."""

from __future__ import annotations

import errno
import socket
import struct

import pytest
from diag_helpers import FakeSystem

from router_cli.diagnostics import probes
from router_cli.diagnostics.probes import PingStats
from router_cli.diagnostics.system import CommandResult, RealSystem


# ── statistics ───────────────────────────────────────────────────────────────
def test_ping_statistics() -> None:
    stats = PingStats("192.0.2.1", 10, 8, tuple(float(n) for n in range(1, 9)))
    assert stats.alive and stats.loss_pct == 20.0
    assert (stats.min_ms, stats.max_ms, stats.avg_ms) == (1.0, 8.0, 4.5)
    assert stats.p95_ms == 8.0  # nearest rank: ceil(0.95 * 8) = 8th value


def test_p95_ignores_a_single_outlier_in_a_short_burst_only_when_it_is_not_the_top_rank() -> None:
    many = PingStats("t", 20, 20, tuple([1.0] * 19 + [90.0]))
    assert many.p95_ms == 1.0  # the 19th of 20 values
    assert many.max_ms == 90.0


def test_nothing_received_has_no_latency_and_full_loss() -> None:
    dead = PingStats("192.0.2.13", 10, 0, (), "host unreachable")
    assert not dead.alive and dead.loss_pct == 100.0
    assert (dead.min_ms, dead.avg_ms, dead.max_ms, dead.p95_ms) == (None, None, None, None)
    assert PingStats("t", 0, 0).loss_pct == 0.0


# ── wire format ──────────────────────────────────────────────────────────────
def test_echo_request_is_a_valid_icmp_echo() -> None:
    packet = probes.echo_request(7)
    assert packet[0] == 8 and packet[1] == 0  # echo request
    assert struct.unpack("!H", packet[6:8])[0] == 7
    padded = packet if len(packet) % 2 == 0 else packet + b"\0"
    words = struct.unpack(f"!{len(padded) // 2}H", padded)
    total = sum(words)
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    assert total & 0xFFFF == 0xFFFF  # the checksum verifies


def ping_sockets_allowed() -> bool:
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP).close()
    except OSError:
        return False
    return True


@pytest.mark.skipif(not ping_sockets_allowed(), reason="this kernel gives no ping sockets")
def test_burst_to_loopback_matches_every_reply_by_sequence() -> None:
    stats = probes.icmp_burst("127.0.0.1", system=RealSystem(), count=4, interval=0.02, timeout=1)
    assert stats.sent == 4 and stats.received == 4 and stats.loss_pct == 0.0
    assert len(stats.rtts_ms) == 4 and all(0 <= r < 500 for r in stats.rtts_ms)
    assert stats.error is None


# ── the ping program as a fallback ───────────────────────────────────────────
PING_OUT = """\
PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.
64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=1.31 ms
64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.98 ms
64 bytes from 192.0.2.1: icmp_seq=4 ttl=64 time=4.77 ms

--- 192.0.2.1 ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 602ms
rtt min/avg/max/mdev = 0.980/2.353/4.770/1.700 ms
"""


def refuse_ping_socket(*_args: object, **_kwargs: object) -> socket.socket:
    raise PermissionError(errno.EACCES, "Permission denied")


def test_fallback_runs_the_ping_program_and_parses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probes, "_ping_socket", refuse_ping_socket)
    system = FakeSystem()
    system.on("ping", out=PING_OUT)
    stats = probes.icmp_burst("192.0.2.1", system=system, count=4, interval=0.05, timeout=1)
    assert (stats.sent, stats.received) == (4, 3)
    assert stats.rtts_ms == (1.31, 0.98, 4.77)
    (argv,) = system.commands
    assert argv[:4] == ("ping", "-n", "-c", "4")
    assert argv[argv.index("-i") + 1] == "0.2"  # an unprivileged ping may not go faster
    assert "-I" not in argv and "-r" not in argv and argv[-1] == "192.0.2.1"


def test_fallback_on_link_binds_the_interface_and_skips_routing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probes, "_ping_socket", refuse_ping_socket)
    system = FakeSystem()
    system.on("ping", out=PING_OUT)
    probes.icmp_burst("198.51.100.1", system=system, iface="eth0", on_link=True, count=1)
    (argv,) = system.commands
    assert argv[argv.index("-I") + 1] == "eth0" and "-r" in argv


def test_fallback_total_loss_and_missing_program(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probes, "_ping_socket", refuse_ping_socket)
    lost = FakeSystem()
    lost.on(
        "ping",
        rc=1,
        out="--- t ping statistics ---\n3 packets transmitted, 0 received, 100% packet loss\n",
    )
    stats = probes.icmp_burst("192.0.2.13", system=lost, count=3)
    assert (stats.sent, stats.received, stats.rtts_ms) == (3, 0, ())
    missing = probes.icmp_burst("192.0.2.13", system=FakeSystem(), count=3)
    assert missing.sent == 0 and missing.error is not None and "ping" in missing.error
    broken = FakeSystem()
    broken.handlers.append(
        lambda argv: CommandResult(2, "", "ping: connect: Network is unreachable")
    )
    stats = probes.icmp_burst("192.0.2.13", system=broken, count=3)
    assert stats.received == 0 and stats.error == "ping: connect: Network is unreachable"


# ── DNS ──────────────────────────────────────────────────────────────────────
def response(ident: int, rcode: int = 0, answers: int = 1, flags_extra: int = 0) -> bytes:
    flags = 0x8180 | rcode | flags_extra
    return struct.pack("!HHHHHH", ident, flags, 1, answers, 0, 0) + b"\x07example\x03com\0\0\1\0\1"


def test_query_encoding() -> None:
    packet = probes.encode_query(0x1234, "Example.com.")
    ident, flags, questions, answers, authority, extra = struct.unpack("!HHHHHH", packet[:12])
    assert (ident, flags, questions, answers, authority, extra) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert packet[12:] == b"\x07Example\x03com\x00" + struct.pack("!HH", 1, 1)


def test_response_decoding() -> None:
    assert probes.decode_response(response(5), 5) == (0, 1)
    assert probes.decode_response(response(5, rcode=3, answers=0), 5) == (3, 0)
    assert probes.decode_response(response(6), 5) is None  # somebody else's answer
    assert probes.decode_response(b"\0" * 5, 5) is None  # short
    query = struct.pack("!HHHHHH", 5, 0x0100, 1, 0, 0, 0)
    assert probes.decode_response(query, 5) is None  # a query, not a response


class FakeDnsSocket:
    def __init__(self, replies: list[bytes | BaseException], ticks: list[float]) -> None:
        self.replies = replies
        self.ticks = ticks
        self.connected: tuple[str, int] | None = None
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, value: float | None, /) -> None:
        self.timeout = value

    def connect(self, address: tuple[str, int], /) -> None:
        self.connected = address

    def send(self, data: bytes, /) -> int:
        self.sent.append(data)
        return len(data)

    def recv(self, size: int, /) -> bytes:
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self.closed = True


def query(
    replies: list[bytes | BaseException], ticks: list[float] | None = None
) -> tuple[probes.DnsAnswer, FakeDnsSocket]:
    clock = iter(ticks or [0.0, 0.025])
    sock = FakeDnsSocket(replies, [])
    answer = probes.dns_query(
        "192.0.2.1",
        "example.com",
        ident=9,
        socket_factory=lambda: sock,
        monotonic=lambda: next(clock),
    )
    return answer, sock


def test_a_good_answer_is_timed() -> None:
    answer, sock = query([response(9)])
    assert answer.ok and answer.rcode == 0 and answer.answers == 1 and answer.error is None
    assert answer.rtt_ms == pytest.approx(25.0)
    assert sock.connected == ("192.0.2.1", 53) and sock.closed
    assert struct.unpack("!H", sock.sent[0][:2])[0] == 9


@pytest.mark.parametrize(
    ("rcode", "answers", "error"),
    [
        (3, 0, "NXDOMAIN"),
        (2, 0, "SERVFAIL"),
        (5, 0, "REFUSED"),
        (0, 0, "no answer"),
        (9, 0, "rcode 9"),
    ],
)
def test_an_answer_that_is_not_an_answer(rcode: int, answers: int, error: str) -> None:
    answer, _ = query([response(9, rcode=rcode, answers=answers)])
    assert not answer.ok and answer.error == error and answer.rtt_ms is not None


def test_timeouts_and_socket_errors_are_answers_not_exceptions() -> None:
    answer, sock = query([TimeoutError()])
    assert not answer.ok and answer.error == "timeout" and answer.rtt_ms is None and sock.closed
    answer, _ = query([ConnectionRefusedError(errno.ECONNREFUSED, "refused")])
    assert answer.error == "refused"
    answer, _ = query([OSError(errno.ENETUNREACH, "unreachable")])
    assert answer.error == "network unreachable"


def test_a_stray_datagram_is_skipped_until_the_real_answer() -> None:
    answer, _ = query([response(1234), response(9)], ticks=[0.0, 0.01, 0.03])
    assert answer.ok and answer.rtt_ms == pytest.approx(30.0)


def test_dns_socket_that_cannot_be_opened() -> None:
    def refuse() -> FakeDnsSocket:
        raise OSError(errno.EMFILE, "Too many open files")

    answer = probes.dns_query("192.0.2.1", "example.com", socket_factory=refuse)
    assert not answer.ok and answer.error == "Too many open files"
