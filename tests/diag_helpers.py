"""Builders for the diagnostics tests: synthetic journal lines, a fake system, a fake clock.

Everything is synthetic: host ``testhost``, interface ``eth0``, TEST-NET addresses
(192.0.2.0/24 is the LAN, 198.51.100.0/24 a foreign one), MACs 02:00:00:*. The line SHAPES are
those of a real journal (``journalctl -o short-iso-precise``), with invented content.
"""

from __future__ import annotations

import ipaddress
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from router_cli.diagnostics import journal
from router_cli.diagnostics.facts import Facts
from router_cli.diagnostics.system import CommandResult

TZ = timezone(timedelta(hours=1))
IFACE = "eth0"
HOST = "testhost"
LAN = "192.0.2.0/24"
GATEWAY = "192.0.2.1"
DHCP_SERVER = "192.0.2.39"
LOCAL_IP = "192.0.2.56"
FOREIGN_NET = "198.51.100.0/24"
FOREIGN_IP = "198.51.100.68"
FOREIGN_GATEWAY = "198.51.100.1"
LOCAL_MAC = "02:00:00:00:00:56"
GATEWAY_MAC = "02:00:00:00:00:01"


def at(
    day: int, hh: int, mm: int, ss: float = 0.0, *, month: int = 12, tz: timezone = TZ
) -> datetime:
    whole = int(ss)
    return datetime(2026, month, day, hh, mm, whole, round((ss - whole) * 1_000_000), tzinfo=tz)


def stamp(moment: datetime, precise: bool = True) -> str:
    """The timestamp ``journalctl -o short-iso-precise`` prints."""
    if precise:
        base = moment.strftime("%Y-%m-%dT%H:%M:%S.%f")
        return f"{base}{_offset(moment)}"
    return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}{_offset(moment)}"


def _offset(moment: datetime) -> str:
    raw = moment.strftime("%z")
    return f"{raw[:3]}:{raw[3:]}"


def kernel_link(
    moment: datetime,
    up: bool,
    iface: str = IFACE,
    *,
    flow: str = "rx/tx",
    speed: str = "1Gbps/Full",
) -> str:
    state = f"Up - {speed} - flow control {flow}" if up else "Down"
    return f"{stamp(moment)} {HOST} kernel: r8169 0000:05:00.0 {iface}: Link is {state}"


def nm_line(moment: datetime, message: str, pid: int = 5881) -> str:
    return f"{stamp(moment)} {HOST} NetworkManager[{pid}]: <info>  [1797386415.0402] {message}"


def nm_carrier_lost(moment: datetime, iface: str = IFACE) -> str:
    return nm_line(
        moment,
        f"device ({iface}): state change: activated -> unavailable "
        "(reason 'carrier-changed', managed-type: 'full')",
    )


def nm_carrier_up(moment: datetime, iface: str = IFACE) -> str:
    return nm_line(moment, f"device ({iface}): carrier: link connected")


def nm_new_lease(
    moment: datetime, address: str, iface: str = IFACE, *, acd_pending: bool = True
) -> list[str]:
    """NetworkManager logs a lease twice: once with ``acd pending``, then for real."""
    base = f"dhcp4 ({iface}): state changed new lease, address={address}"
    lines = []
    if acd_pending:
        lines.append(nm_line(moment, f"{base}, acd pending"))
    lines.append(nm_line(moment + timedelta(milliseconds=120), base))
    return lines


def night_lines(
    day: date,
    *,
    first_down: tuple[int, int, int] = (3, 0, 9),
    gaps: Sequence[float] = (17.9, 14.4, 27.0),
    iface: str = IFACE,
    nm_follows: bool = True,
    nm_delay: float = 6.0,
    tz: timezone = TZ,
) -> list[str]:
    """One double-bounce: Down, Up +gaps[0], Down +gaps[1], Up +gaps[2] (the real shape)."""
    t = datetime(day.year, day.month, day.day, *first_down, tzinfo=tz)
    lines: list[str] = []
    up = False
    for gap in (0.0, *gaps):
        t = t + timedelta(seconds=gap)
        lines.append(kernel_link(t, up, iface))
        if nm_follows:
            if up:
                lines.append(nm_carrier_up(t + timedelta(milliseconds=1), iface))
            else:
                lines.append(nm_carrier_lost(t + timedelta(seconds=nm_delay), iface))
        up = not up
    return lines


def nights(days: Sequence[int], *, seed: int = 7, month: int = 12, **kwargs: object) -> list[str]:
    """The nightly double-bounce on each given day of the month, +-1 s of jitter."""
    rng = random.Random(seed)
    lines: list[str] = []
    for d in days:
        gaps = (
            17.0 + rng.random() * 1.8,
            14.0 + rng.random(),
            21.0 + rng.random() * 13.0,
        )
        second = 8 + rng.randint(0, 2)
        lines += night_lines(
            date(2026, month, d),
            first_down=(3, 0, second),
            gaps=gaps,
            **kwargs,  # type: ignore[arg-type]
        )
    return sorted(lines)


# ── a fake host ──────────────────────────────────────────────────────────────
@dataclass
class FakeClock:
    """Time that moves only when something sleeps."""

    current: datetime = field(default_factory=lambda: at(17, 21, 0))
    sleeps: list[float] = field(default_factory=list)

    def now(self) -> datetime:
        return self.current

    def monotonic(self) -> float:
        return self.current.timestamp()

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.current += timedelta(seconds=seconds)


Handler = Callable[[Sequence[str]], CommandResult | None]


@dataclass
class FakeSystem:
    """Canned answers for the commands and files diagnostics reads; records every command."""

    clock: FakeClock = field(default_factory=FakeClock)
    files: dict[str, str] = field(default_factory=dict)
    handlers: list[Handler] = field(default_factory=list)
    commands: list[tuple[str, ...]] = field(default_factory=list)

    def now(self) -> datetime:
        return self.clock.now()

    def monotonic(self) -> float:
        return self.clock.monotonic()

    def sleep(self, seconds: float) -> None:
        self.clock.sleep(seconds)

    def read_text(self, path: str) -> str | None:
        return self.files.get(path)

    def exists(self, path: str) -> bool:
        prefix = path.rstrip("/") + "/"
        return path in self.files or any(name.startswith(prefix) for name in self.files)

    def run(self, argv: Sequence[str], timeout: float = 10.0) -> CommandResult:
        self.commands.append(tuple(argv))
        for handler in self.handlers:
            answer = handler(argv)
            if answer is not None:
                return answer
        return CommandResult(127, "", f"{argv[0]}: not found")

    def on(self, *prefix: str, out: str = "", rc: int = 0, err: str = "") -> None:
        """Answer any command starting with ``prefix``."""

        def handler(argv: Sequence[str]) -> CommandResult | None:
            if tuple(argv[: len(prefix)]) == prefix:
                return CommandResult(rc, out, err)
            return None

        self.handlers.append(handler)


def make_facts(
    *journal_lines: str,
    now: datetime | None = None,
    days: float = 3,
    active: bool = False,
    parse: bool = True,
    **overrides: object,
) -> Facts:
    """Facts for the synthetic LAN, with the given journal lines already analysed."""
    moment = now or at(17, 21, 0)
    facts = Facts(
        now=moment,
        since=moment - timedelta(days=days),
        active=active,
        iface=IFACE,
        local_ip=LOCAL_IP,
        network=ipaddress.IPv4Network(LAN),
        gateway=GATEWAY,
        mac=LOCAL_MAC,
        vendor_of=lambda mac: {"02:00:00:00:00:01": "Huawei", "02:00:00:00:00:13": "Xiaomi"}.get(
            mac
        ),
    )
    if parse:
        parsed = [journal.parse_line(raw) for raw in journal_lines]
        facts.journal = journal.analyse([p for p in parsed if p is not None], IFACE)
    for key, value in overrides.items():
        setattr(facts, key, value)
    return facts
