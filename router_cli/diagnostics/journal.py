"""journal — read the system journal and pull out what a link/DHCP diagnosis needs.

``journalctl -o short-iso-precise`` prints one line per entry::

    2026-12-16T03:00:09.032267+01:00 host kernel: r8169 0000:05:00.0 eth0: Link is Down
    2026-12-16T03:00:15.040230+01:00 host NetworkManager[5881]: <info>  [..] device (eth0): ...

and everything below is a parser over those lines, with no I/O of its own (the one reader,
:func:`read_journal`, goes through the :class:`~.system.System`). Recognised, per interface:

- kernel carrier changes (``Link is Up/Down``; the wording differs per driver)
- the network manager noticing a carrier change afterwards (NetworkManager, systemd-networkd)
- things that could have dropped the link from this side: a deactivation, an administrator's
  ``ip link set``, a suspend/resume, a driver reset
- boots and suspends (a down/up pair that spans one says nothing about the cable)
- DHCPv4 leases (NetworkManager, dhclient, systemd-networkd) with the server where it is logged
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from .system import CommandResult, System

JOURNAL_TIMEOUT_S = 90.0

_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<unit>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<message>.*)$"
)


@dataclass(frozen=True)
class JournalLine:
    at: datetime
    host: str
    unit: str  # the syslog identifier: kernel, NetworkManager, sudo, ...
    message: str
    raw: str

    def quote(self) -> str:
        """The line without its timestamp and host: what the evidence shows."""
        return f"{self.unit}: {self.message}"


def parse_line(raw: str) -> JournalLine | None:
    match = _LINE.match(raw.rstrip("\n"))
    if match is None:
        return None
    stamp = match["ts"].replace(",", ".")
    try:
        at = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.astimezone()
    return JournalLine(
        at=at,
        host=match["host"],
        unit=match["unit"],
        message=match["message"],
        raw=raw.rstrip("\n"),
    )


@dataclass(frozen=True)
class LinkEvent:
    """The kernel reporting the carrier of ``iface`` going up or down."""

    at: datetime
    iface: str
    up: bool
    speed_mbps: int | None
    duplex: str | None  # "full" | "half"
    flow_control: str | None  # "rx/tx", "off", ...
    line: JournalLine


@dataclass(frozen=True)
class Reaction:
    """The network manager noticing a carrier change (it follows the kernel's report)."""

    at: datetime
    up: bool
    by: str  # "NetworkManager" | "systemd-networkd"
    line: JournalLine


TriggerKind = Literal["deactivate", "audit", "suspend", "driver-reset", "admin-command"]


@dataclass(frozen=True)
class Trigger:
    """Something on this host that can drop a link: its own doing, not the peer's."""

    at: datetime
    kind: TriggerKind
    line: JournalLine


@dataclass(frozen=True)
class Marker:
    """A boot, suspend or resume: a down/up pair spanning one is the host, not the cable."""

    at: datetime
    kind: Literal["boot", "suspend", "resume"]
    line: JournalLine


@dataclass(frozen=True)
class LeaseEvent:
    """A DHCPv4 lease the host took. ``server`` is known only where the log names it."""

    at: datetime
    iface: str | None
    address: str
    server: str | None
    gateway: str | None
    by: str  # "NetworkManager" | "dhclient" | "systemd-networkd"
    line: JournalLine


@dataclass
class JournalFacts:
    lines: int = 0
    links: list[LinkEvent] = field(default_factory=list)
    reactions: list[Reaction] = field(default_factory=list)
    triggers: list[Trigger] = field(default_factory=list)
    markers: list[Marker] = field(default_factory=list)
    leases: list[LeaseEvent] = field(default_factory=list)
    error: str | None = None  # why nothing could be read at all
    caveat: str | None = None  # why what was read may be incomplete


def journal_pattern(iface: str) -> str:
    """The ``journalctl -g`` regex (PCRE2, case-insensitive) for every entry :func:`analyse`
    can use. Narrow on purpose: a busy host's journal holds millions of lines."""
    name = re.escape(iface)
    alternatives = [
        r"Link (is )?(up|down)",  # the kernel's carrier report, in every driver's wording
        rf"device \({name}\): (carrier|state change)",
        rf"{name}: (Lost|Gained) carrier",
        rf"dhcp4 \({name}\)",
        r"DHCPACK of",
        r"DHCPv4 address",
        r'audit: op="(connection-(activate|deactivate|delete|update)|device-reapply'
        r'|networking-control)"',
        r"PM: (suspend|hibernation) (entry|exit)",
        r"NETDEV WATCHDOG|Hardware Unit Hang|Reset adapter",
        r"Linux version \d",
        r"COMMAND=.*(ip |ifconfig|ifdown|ifup|ethtool|mii-tool|nmcli|networkctl|netplan"
        r"|NetworkManager|systemd-networkd|networking)",
    ]
    return "(?i)(" + "|".join(alternatives) + ")"


def _local(moment: datetime) -> str:
    """What ``journalctl --since`` reads: local wall-clock time."""
    return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")


_NOT_SEEING = "not seeing messages from other users"


def _journalctl_argv(iface: str, since: datetime, until: datetime | None) -> list[str]:
    argv = ["journalctl", "--no-pager", "-o", "short-iso-precise", "--since", _local(since)]
    if until is not None:
        argv += ["--until", _local(until)]
    return [*argv, "-g", journal_pattern(iface)]


def _failure(result: CommandResult) -> str | None:
    """Why the read gave nothing usable; None when it gave something (even nothing found)."""
    if result.rc == 127:
        return "journalctl is not installed: there is no systemd journal to read"
    if result.rc in (0, 124) or (result.rc == 1 and "No entries" in result.out):
        return None
    reason = next((ln for ln in (result.err or result.out).splitlines() if ln.strip()), "")
    return f"journalctl failed (exit {result.rc}): {reason or 'no message'}"


def _caveat(result: CommandResult) -> str | None:
    notes = []
    if result.rc == 124:
        notes.append(
            f"journalctl timed out after {JOURNAL_TIMEOUT_S:g} s; older entries may be missing"
        )
    if _NOT_SEEING in result.err or _NOT_SEEING in result.out:
        notes.append(
            "this user sees only its own journal entries, not the kernel's or the system's; "
            "add it to the systemd-journal (or adm) group to read them"
        )
    return "; ".join(notes) or None


def read_journal(
    system: System, iface: str, since: datetime, until: datetime | None = None
) -> tuple[list[JournalLine], str | None, str | None]:
    """(lines, error, caveat) from ``journalctl`` for the entries diagnostics cares about."""
    result = system.run(_journalctl_argv(iface, since, until), JOURNAL_TIMEOUT_S)
    failure = _failure(result)
    if failure is not None:
        return [], failure, None
    parsed = (parse_line(raw) for raw in result.out.splitlines())
    return [line for line in parsed if line is not None], None, _caveat(result)


_SPEED = re.compile(r"(?P<n>\d+(?:\.\d+)?)\s*(?P<unit>[GM])bps", re.I)
_DUPLEX = re.compile(r"\b(?P<d>full|half)\b", re.I)
_FLOW = re.compile(r"flow control:?\s*(?P<mode>[\w/]+)", re.I)


def parse_link_events(lines: Iterable[JournalLine], iface: str) -> list[LinkEvent]:
    name = re.escape(iface)
    pattern = re.compile(
        rf"(?<![\w.+-]){name}(?![\w.+-]).*?\bLink (?:is )?(?P<state>up|down)\b(?P<rest>.*)$",
        re.I,
    )
    events: list[LinkEvent] = []
    for line in lines:
        if line.unit != "kernel":
            continue
        match = pattern.search(line.message)
        if match is None:
            continue
        rest = match["rest"]
        speed = _SPEED.search(rest)
        duplex = _DUPLEX.search(rest)
        flow = _FLOW.search(rest)
        events.append(
            LinkEvent(
                at=line.at,
                iface=iface,
                up=match["state"].lower() == "up",
                speed_mbps=(
                    round(float(speed["n"]) * (1000 if speed["unit"].upper() == "G" else 1))
                    if speed
                    else None
                ),
                duplex=duplex["d"].lower() if duplex else None,
                flow_control=flow["mode"].lower() if flow else None,
                line=line,
            )
        )
    return events


def parse_reactions(lines: Iterable[JournalLine], iface: str) -> list[Reaction]:
    name = re.escape(iface)
    nm_carrier = re.compile(rf"device \({name}\): carrier: link (?P<s>connected|disconnected)")
    nm_state = re.compile(
        rf"device \({name}\): state change: \S+ -> (?P<to>unavailable|disconnected) "
        r"\(reason 'carrier-changed'"
    )
    networkd = re.compile(rf"^{name}: (?P<s>Lost|Gained) carrier")
    found: list[Reaction] = []
    for line in lines:
        if line.unit.startswith("NetworkManager"):
            if match := nm_carrier.search(line.message):
                found.append(Reaction(line.at, match["s"] == "connected", "NetworkManager", line))
            elif match := nm_state.search(line.message):
                found.append(
                    Reaction(line.at, match["to"] == "disconnected", "NetworkManager", line)
                )
        elif line.unit == "systemd-networkd" and (match := networkd.match(line.message)):
            found.append(Reaction(line.at, match["s"] == "Gained", "systemd-networkd", line))
    return found


_AUDIT = re.compile(
    r'audit: op="(connection-(activate|deactivate|delete|update)|device-reapply'
    r'|networking-control)"'
)
_SUSPEND = re.compile(r"PM: (?:suspend|hibernation) (?P<edge>entry|exit)")
_ADMIN_GLOBAL = re.compile(
    r"\bnmcli\b|\bnetplan (?:apply|try)\b|\b(?:ifdown|ifup) -a\b"
    r"|\bsystemctl\b.*\b(?:restart|stop|reload)\b.*\b(?:NetworkManager|networking|systemd-networkd)\b"
)
_ADMIN_LINK = re.compile(r"\b(?:ip|ifconfig|ifdown|ifup|ethtool|mii-tool|networkctl)\b")


class _TriggerParser:
    """Recognises what on this host can drop the link of one interface."""

    def __init__(self, iface: str) -> None:
        name = re.escape(iface)
        self.deactivating = re.compile(rf"device \({name}\): state change: \S+ -> deactivating")
        self.reset = re.compile(
            rf"NETDEV WATCHDOG: {name}\b|{name}: .*(?:Hardware Unit Hang|Reset adapter)", re.I
        )
        self.mentions = re.compile(rf"(?<![\w.+-]){name}(?![\w.+-])")

    def parse(self, line: JournalLine) -> Trigger | None:
        if line.unit.startswith("NetworkManager"):
            return self._manager(line)
        if line.unit == "kernel":
            return self._kernel(line)
        if line.unit in ("sudo", "su"):
            return self._administrator(line)
        return None

    def _manager(self, line: JournalLine) -> Trigger | None:
        if self.deactivating.search(line.message):
            return Trigger(line.at, "deactivate", line)
        if _AUDIT.search(line.message):
            return Trigger(line.at, "audit", line)
        return None

    def _kernel(self, line: JournalLine) -> Trigger | None:
        if _SUSPEND.search(line.message):
            return Trigger(line.at, "suspend", line)
        if self.reset.search(line.message):
            return Trigger(line.at, "driver-reset", line)
        return None

    def _administrator(self, line: JournalLine) -> Trigger | None:
        _, found, command = line.message.partition("COMMAND=")
        if not found:
            return None
        touches_link = self.mentions.search(command) and _ADMIN_LINK.search(command)
        if _ADMIN_GLOBAL.search(command) or touches_link:
            return Trigger(line.at, "admin-command", line)
        return None


def parse_triggers(lines: Iterable[JournalLine], iface: str) -> list[Trigger]:
    parser = _TriggerParser(iface)
    parsed = (parser.parse(line) for line in lines)
    return [trigger for trigger in parsed if trigger is not None]


def parse_markers(lines: Iterable[JournalLine]) -> list[Marker]:
    found: list[Marker] = []
    for line in lines:
        if line.unit != "kernel":
            continue
        if line.message.startswith("Linux version "):
            found.append(Marker(line.at, "boot", line))
        elif match := _SUSPEND.search(line.message):
            found.append(Marker(line.at, "suspend" if match["edge"] == "entry" else "resume", line))
    return found


ACD_FINISH_S = 10.0  # NetworkManager logs "acd pending", then the lease proper, within this


class _LeaseParser:
    """Recognises the lease lines of NetworkManager, dhclient and systemd-networkd."""

    def __init__(self, iface: str) -> None:
        name = re.escape(iface)
        self.iface = iface
        self.nm = re.compile(
            rf"dhcp4 \({name}\): state changed new lease, address=(?P<ip>[\d.]+)"
            r"(?P<acd>, acd pending)?"
        )
        self.dhclient = re.compile(r"DHCPACK of (?P<ip>[\d.]+) from (?P<server>[\d.]+)")
        self.networkd = re.compile(
            rf"^{name}: DHCPv4 address (?P<ip>[\d.]+)/\d+(?:, gateway (?P<gw>[\d.]+))? "
            r"acquired from (?P<server>[\d.]+)"
        )

    def parse(self, line: JournalLine) -> tuple[LeaseEvent, bool] | None:
        """(lease, still pending address-conflict detection) for a lease line, else None."""
        if line.unit.startswith("NetworkManager"):
            return self._manager(line)
        if line.unit == "dhclient":
            return self._dhclient(line)
        if line.unit == "systemd-networkd":
            return self._networkd(line)
        return None

    def _manager(self, line: JournalLine) -> tuple[LeaseEvent, bool] | None:
        match = self.nm.search(line.message)
        if match is None:
            return None
        lease = LeaseEvent(line.at, self.iface, match["ip"], None, None, "NetworkManager", line)
        return lease, match["acd"] is not None

    def _dhclient(self, line: JournalLine) -> tuple[LeaseEvent, bool] | None:
        match = self.dhclient.search(line.message)
        if match is None:
            return None
        lease = LeaseEvent(line.at, None, match["ip"], match["server"], None, "dhclient", line)
        return lease, False

    def _networkd(self, line: JournalLine) -> tuple[LeaseEvent, bool] | None:
        match = self.networkd.search(line.message)
        if match is None:
            return None
        lease = LeaseEvent(
            line.at, self.iface, match["ip"], match["server"], match["gw"], "systemd-networkd", line
        )
        return lease, False


def _without_unfinished_duplicates(events: list[tuple[LeaseEvent, bool]]) -> list[LeaseEvent]:
    """Drop an "acd pending" lease line that a finished one for the same address follows."""
    final = [lease for lease, pending in events if not pending]

    def finished(lease: LeaseEvent) -> bool:
        return any(
            other.address == lease.address
            and 0 <= (other.at - lease.at).total_seconds() <= ACD_FINISH_S
            for other in final
        )

    return [lease for lease, pending in events if not (pending and finished(lease))]


def parse_leases(lines: Iterable[JournalLine], iface: str) -> list[LeaseEvent]:
    parser = _LeaseParser(iface)
    parsed = (parser.parse(line) for line in lines)
    return _without_unfinished_duplicates([event for event in parsed if event is not None])


def analyse(lines: list[JournalLine], iface: str) -> JournalFacts:
    return JournalFacts(
        lines=len(lines),
        links=parse_link_events(lines, iface),
        reactions=parse_reactions(lines, iface),
        triggers=parse_triggers(lines, iface),
        markers=parse_markers(lines),
        leases=parse_leases(lines, iface),
    )
