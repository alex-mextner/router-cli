"""Journal parsing: kernel link events, the manager's reaction, local triggers, leases."""

from __future__ import annotations

from datetime import timedelta

from diag_helpers import (
    FOREIGN_IP,
    HOST,
    IFACE,
    FakeSystem,
    at,
    kernel_link,
    nm_carrier_lost,
    nm_carrier_up,
    nm_line,
    nm_new_lease,
    stamp,
)

from router_cli.diagnostics import journal
from router_cli.diagnostics.journal import JournalLine, parse_line
from router_cli.diagnostics.system import CommandResult


def lines(*raw: str) -> list[JournalLine]:
    parsed = [parse_line(r) for r in raw]
    return [p for p in parsed if p is not None]


def raw(unit: str, message: str, moment=None, pid: int | None = None) -> str:  # type: ignore[no-untyped-def]
    ident = f"{unit}[{pid}]" if pid else unit
    return f"{stamp(moment or at(16, 3, 0, 9))} {HOST} {ident}: {message}"


# ── the line ─────────────────────────────────────────────────────────────────
def test_parse_line_precise_and_plain_and_compact_offset() -> None:
    a = parse_line(kernel_link(at(16, 3, 0, 9.032267), False))
    assert a is not None and a.unit == "kernel" and a.host == HOST
    assert a.at == at(16, 3, 0, 9.032267)
    assert a.message == "r8169 0000:05:00.0 eth0: Link is Down"
    assert a.quote() == "kernel: r8169 0000:05:00.0 eth0: Link is Down"
    b = parse_line("2026-12-16T03:00:09+0100 testhost kernel: eth0: Link is Down")
    assert b is not None and b.at == at(16, 3, 0, 9)
    c = parse_line("2026-12-16T02:00:09Z testhost kernel: eth0: Link is Down")
    assert c is not None and c.at == at(16, 3, 0, 9)


def test_parse_line_keeps_pid_out_of_the_unit_and_colons_in_the_message() -> None:
    line = parse_line(raw("systemd-networkd", "eth0: Gained carrier", pid=742))
    assert line is not None and line.unit == "systemd-networkd"
    assert line.message == "eth0: Gained carrier"


def test_parse_line_rejects_journal_chatter() -> None:
    for junk in (
        "-- No entries --",
        "-- Boot 5d2e0f66 --",
        "Hint: You are currently not seeing messages from other users and the system.",
        "",
        "2026-13-45T99:00:00+01:00 h u: m",
    ):
        assert parse_line(junk) is None


# ── kernel link events ───────────────────────────────────────────────────────
def test_link_events_of_the_interface_only() -> None:
    down = kernel_link(at(16, 3, 0, 9), False)
    up = kernel_link(at(16, 3, 0, 26), True)
    other = kernel_link(at(16, 3, 0, 10), False, "eth1")
    quoted = raw("NetworkManager", "device (eth0): link is down in a quote", pid=1)
    events = journal.parse_link_events(lines(down, up, other, quoted), IFACE)
    assert [(e.up, e.at) for e in events] == [(False, at(16, 3, 0, 9)), (True, at(16, 3, 0, 26))]
    assert events[1].speed_mbps == 1000 and events[1].duplex == "full"
    assert events[1].flow_control == "rx/tx"
    assert events[0].speed_mbps is None


def test_link_event_wording_of_other_drivers() -> None:
    cases = {
        "e1000e 0000:00:1f.6 eth0: NIC Link is Down": (False, None, None, None),
        "e1000e 0000:00:1f.6 eth0: NIC Link is Up 1000 Mbps Full Duplex, Flow Control: Rx/Tx": (
            True,
            1000,
            "full",
            "rx/tx",
        ),
        (
            "igb 0000:03:00.0 eth0: igb: eth0 NIC Link is Up 100 Mbps Half Duplex, "
            "Flow Control: None"
        ): (
            True,
            100,
            "half",
            "none",
        ),
        "tg3 0000:02:00.0 eth0: Link is up at 1000 Mbps, full duplex": (True, 1000, "full", None),
        "mlx5_core 0000:03:00.0 eth0: Link up": (True, None, None, None),
        "r8169 0000:05:00.0 eth0: Link is Up - 10Gbps/Full - flow control off": (
            True,
            10000,
            "full",
            "off",
        ),
        "r8169 0000:05:00.0 eth0: Link is Up - 100Mbps/Full - flow control rx/tx": (
            True,
            100,
            "full",
            "rx/tx",
        ),
    }
    for message, (up, speed, duplex, flow) in cases.items():
        (event,) = journal.parse_link_events(lines(raw("kernel", message)), IFACE)
        assert (event.up, event.speed_mbps, event.duplex, event.flow_control) == (
            up,
            speed,
            duplex,
            flow,
        ), message


def test_interface_names_with_regex_characters_are_matched_literally() -> None:
    line = raw("kernel", "r8169 0000:05:00.0 en.p4+s0: Link is Down")
    assert journal.parse_link_events(lines(line), "en.p4+s0")
    assert not journal.parse_link_events(lines(line), "enxp4xs0")


# ── the manager follows the kernel ───────────────────────────────────────────
def test_reactions_of_networkmanager_and_networkd() -> None:
    parsed = lines(
        nm_carrier_lost(at(16, 3, 0, 15.04)),
        nm_carrier_up(at(16, 3, 0, 26.79)),
        nm_line(at(16, 3, 0, 27), "device (eth0): carrier: link disconnected"),
        nm_line(
            at(16, 3, 0, 28),
            "device (eth0): state change: unavailable -> disconnected (reason 'carrier-changed')",
        ),
        raw("systemd-networkd", "eth0: Lost carrier", at(16, 3, 1, 0), pid=742),
        raw("systemd-networkd", "eth0: Gained carrier", at(16, 3, 1, 5), pid=742),
        nm_carrier_lost(at(16, 3, 0, 15.04), "eth1"),
    )
    got = [(r.by, r.up, r.at.second) for r in journal.parse_reactions(parsed, IFACE)]
    assert got == [
        ("NetworkManager", False, 15),
        ("NetworkManager", True, 26),
        ("NetworkManager", False, 27),
        ("NetworkManager", True, 28),
        ("systemd-networkd", False, 0),
        ("systemd-networkd", True, 5),
    ]


def test_a_deliberate_deactivation_is_not_a_carrier_reaction() -> None:
    line = nm_line(
        at(16, 3, 0, 8),
        "device (eth0): state change: activated -> deactivating (reason 'user-requested')",
    )
    assert journal.parse_reactions(lines(line), IFACE) == []


# ── local triggers ───────────────────────────────────────────────────────────
def test_local_triggers_are_recognised() -> None:
    parsed = lines(
        nm_line(
            at(16, 3, 0, 1),
            "device (eth0): state change: activated -> deactivating (reason 'user-requested')",
        ),
        nm_line(
            at(16, 3, 0, 2),
            'audit: op="connection-activate" uuid="x" name="wired" pid=7 uid=1000 result="success"',
        ),
        raw("kernel", "PM: suspend entry (deep)", at(16, 3, 0, 3)),
        raw("kernel", "NETDEV WATCHDOG: eth0 (r8169): transmit queue 0 timed out", at(16, 3, 0, 4)),
        raw("kernel", "e1000e 0000:00:1f.6 eth0: Detected Hardware Unit Hang", at(16, 3, 0, 5)),
        raw(
            "sudo",
            "tester : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/ip link set eth0 down",
            at(16, 3, 0, 6),
            pid=99,
        ),
        raw(
            "sudo",
            "tester : TTY=pts/1 ; PWD=/ ; USER=root ; "
            "COMMAND=/usr/bin/systemctl restart NetworkManager",
            at(16, 3, 0, 7),
            pid=99,
        ),
    )
    kinds = [t.kind for t in journal.parse_triggers(parsed, IFACE)]
    assert kinds == [
        "deactivate",
        "audit",
        "suspend",
        "driver-reset",
        "driver-reset",
        "admin-command",
        "admin-command",
    ]


def test_harmless_lines_are_not_triggers() -> None:
    parsed = lines(
        raw("sudo", "tester : USER=root ; COMMAND=/usr/bin/apt update", pid=9),
        raw("kernel", "NETDEV WATCHDOG: eth1 (e1000): transmit queue 0 timed out"),
        nm_line(at(16, 3, 0, 1), "device (eth1): state change: activated -> deactivating"),
        nm_carrier_lost(at(16, 3, 0, 15)),
    )
    assert journal.parse_triggers(parsed, IFACE) == []


def test_boot_suspend_and_resume_markers() -> None:
    parsed = lines(
        raw("kernel", "Linux version 6.8.0-generic (buildd@host) (gcc) #1 SMP", at(14, 16, 43, 0)),
        raw("kernel", "PM: suspend entry (s2idle)", at(15, 23, 0, 0)),
        raw("kernel", "PM: suspend exit", at(16, 7, 0, 0)),
        raw("kernel", "r8169 0000:05:00.0 eth0: Link is Down"),
    )
    assert [(m.kind, m.at.day) for m in journal.parse_markers(parsed)] == [
        ("boot", 14),
        ("suspend", 15),
        ("resume", 16),
    ]


# ── DHCP leases ──────────────────────────────────────────────────────────────
def test_networkmanager_lease_is_logged_twice_but_counted_once() -> None:
    parsed = lines(*nm_new_lease(at(16, 18, 25, 16), FOREIGN_IP))
    (lease,) = journal.parse_leases(parsed, IFACE)
    assert lease.address == FOREIGN_IP and lease.by == "NetworkManager"
    assert lease.iface == IFACE and lease.server is None
    assert lease.at == at(16, 18, 25, 16.12)  # the finished one, not "acd pending"


def test_a_lease_that_never_finished_acd_is_kept_once() -> None:
    parsed = lines(*nm_new_lease(at(16, 18, 25, 16), FOREIGN_IP)[:1])
    (lease,) = journal.parse_leases(parsed, IFACE)
    assert lease.address == FOREIGN_IP


def test_repeated_renewals_are_separate_leases() -> None:
    first = nm_new_lease(at(16, 18, 0, 0), "192.0.2.56", acd_pending=False)
    second = nm_new_lease(at(16, 18, 28, 0), "192.0.2.56", acd_pending=False)
    assert len(journal.parse_leases(lines(*first, *second), IFACE)) == 2


def test_dhclient_and_networkd_leases_name_the_server() -> None:
    parsed = lines(
        raw("dhclient", "DHCPACK of 198.51.100.68 from 198.51.100.1 (xid=0x1a2b3c4d)", pid=1052),
        raw(
            "systemd-networkd",
            "eth0: DHCPv4 address 192.0.2.56/24, gateway 192.0.2.1 acquired from 192.0.2.39",
            at(16, 3, 1, 20),
            pid=742,
        ),
        raw(
            "systemd-networkd",
            "eth1: DHCPv4 address 203.0.113.9/24, gateway 203.0.113.1 acquired from 203.0.113.2",
            pid=742,
        ),
    )
    first, second = journal.parse_leases(parsed, IFACE)
    assert (first.by, first.address, first.server, first.iface) == (
        "dhclient",
        "198.51.100.68",
        "198.51.100.1",
        None,
    )
    assert (second.by, second.address, second.server, second.gateway) == (
        "systemd-networkd",
        "192.0.2.56",
        "192.0.2.39",
        "192.0.2.1",
    )


def test_other_interfaces_leases_are_ignored() -> None:
    parsed = lines(*nm_new_lease(at(16, 3, 0, 0), "203.0.113.5", "eth1"))
    assert journal.parse_leases(parsed, IFACE) == []


# ── the reader ───────────────────────────────────────────────────────────────
def test_pattern_names_the_interface_and_escapes_it() -> None:
    pattern = journal.journal_pattern("en.p4")
    assert "device \\(en\\.p4\\)" in pattern and "dhcp4 \\(en\\.p4\\)" in pattern
    assert pattern.startswith("(?i)")


def test_read_journal_builds_the_query_and_parses_the_output() -> None:
    system = FakeSystem()
    body = "\n".join(
        [
            kernel_link(at(16, 3, 0, 9), False),
            "-- No entries --",
            kernel_link(at(16, 3, 0, 26), True),
        ]
    )
    system.on("journalctl", out=body)
    got, error, caveat = journal.read_journal(system, IFACE, at(14, 21, 0), at(17, 21, 0))
    assert [ln.at.second for ln in got] == [9, 26]
    assert (error, caveat) == (None, None)
    (argv,) = system.commands
    assert argv[0] == "journalctl" and "--no-pager" in argv
    assert argv[argv.index("-o") + 1] == "short-iso-precise"
    assert argv[argv.index("--since") + 1] == "2026-12-14 21:00:00"
    assert argv[argv.index("--until") + 1] == "2026-12-17 21:00:00"
    assert "eth0" in argv[argv.index("-g") + 1]


def test_read_journal_without_journalctl_is_an_error_not_a_crash() -> None:
    got, error, caveat = journal.read_journal(FakeSystem(), IFACE, at(14, 21, 0))
    assert got == [] and caveat is None
    assert error is not None and "journalctl" in error


def test_read_journal_failure_and_hints() -> None:
    system = FakeSystem()
    system.on("journalctl", rc=1, err="Failed to open journal: Permission denied")
    _got, error, _caveat = journal.read_journal(system, IFACE, at(14, 21, 0))
    assert error is not None and "Permission denied" in error

    limited = FakeSystem()
    limited.on(
        "journalctl",
        out=kernel_link(at(16, 3, 0, 9), False),
        err="Hint: You are currently not seeing messages from other users and the system.",
    )
    got, error, caveat = journal.read_journal(limited, IFACE, at(14, 21, 0))
    assert len(got) == 1 and error is None
    assert caveat is not None and "systemd-journal" in caveat

    slow = FakeSystem()
    slow.handlers.append(lambda argv: CommandResult(124, kernel_link(at(16, 3, 0, 9), False), "t"))
    got, error, caveat = journal.read_journal(slow, IFACE, at(14, 21, 0))
    assert len(got) == 1 and error is None and caveat is not None and "timed out" in caveat


def test_analyse_collects_every_kind() -> None:
    body = [
        kernel_link(at(16, 3, 0, 9), False),
        nm_carrier_lost(at(16, 3, 0, 15)),
        kernel_link(at(16, 3, 0, 26), True),
        nm_carrier_up(at(16, 3, 0, 26) + timedelta(milliseconds=1)),
        *nm_new_lease(at(16, 3, 1, 19), "192.0.2.56"),
        raw("kernel", "PM: suspend entry (deep)", at(16, 3, 5, 0)),
    ]
    facts = journal.analyse(lines(*body), IFACE)
    assert facts.lines == 7
    assert (len(facts.links), len(facts.reactions), len(facts.leases)) == (2, 2, 1)
    assert [t.kind for t in facts.triggers] == ["suspend"]
    assert [m.kind for m in facts.markers] == ["suspend"]
