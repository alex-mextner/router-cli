"""The link findings: the nightly flap, local-vs-peer, bursts, NIC health, a clean wire."""

from __future__ import annotations

import json
from datetime import date, timedelta

from diag_helpers import (
    FOREIGN_IP,
    GATEWAY,
    HOST,
    IFACE,
    at,
    kernel_link,
    make_facts,
    night_lines,
    nm_carrier_lost,
    nm_new_lease,
    stamp,
)

from router_cli.diagnostics import check_link, hostnet
from router_cli.diagnostics.findings import Finding


def by_id(findings: list[Finding], id_: str) -> Finding:
    (found,) = [f for f in findings if f.id == id_]
    return found


def nightly(days: range, **kwargs: object) -> list[str]:
    lines: list[str] = []
    for d in days:
        lines += night_lines(date(2026, 12, d), **kwargs)  # type: ignore[arg-type]
    return lines


# ── the owner's pattern: a peer that reboots at 03:00 every night ────────────
def test_the_nightly_double_bounce_is_reported_as_peer_caused_and_scheduled() -> None:
    facts = make_facts(*nightly(range(1, 17)), now=at(17, 21, 0), days=17)
    statuses, findings = check_link.check_link(facts)
    assert {s.name: s.status for s in statuses}["link-journal"] == "ran"

    flaps = by_id(findings, "link.flaps")
    assert flaps.confidence == "CONFIRMED" and flaps.owner_must_act
    assert "16 times" in flaps.title and "other end of the cable" in flaps.title
    text = "\n".join(e.text for e in flaps.evidence)
    assert "AFTER the kernel" in text and "median 6.0 s" in text and "16 of 16" in text
    assert any("Link is Down" in e.text and e.at for e in flaps.evidence)  # the quoted line
    assert any("carrier-changed" in e.text for e in flaps.evidence)  # the manager's reaction
    assert "other end" in flaps.next_check

    pattern = by_id(findings, "link.recurring-outage")
    assert pattern.severity == "critical" and pattern.confidence == "CONFIRMED"
    assert "03:00:09" in pattern.title and "16 separate days" in pattern.title
    evidence = "\n".join(e.text for e in pattern.evidence)
    assert "Down 03:00:09 → Up +17.9 s → Down +14.4 s → Up +27.0 s" in evidence
    assert "59 s of carrier loss" in evidence
    assert "not seen on 2026-12-17" in evidence  # today's 03:00 passed without it
    assert pattern.owner_must_act


def test_a_peer_that_the_manager_never_reported_is_inferred_not_confirmed() -> None:
    facts = make_facts(*nightly(range(1, 6), nm_follows=False), days=7)
    _, findings = check_link.check_link(facts)
    flaps = by_id(findings, "link.flaps")
    assert flaps.confidence == "INFERRED" and "probably" in flaps.title
    assert any("only the missing trigger speaks" in e.text for e in flaps.evidence)


def test_the_hosts_own_doing_is_called_local_and_the_owner_need_not_act() -> None:
    def sudo(hour: int) -> str:
        return (
            f"{stamp(at(16, hour, 0, 5))} {HOST} sudo[99]: tester : TTY=pts/1 ; USER=root ; "
            "COMMAND=/usr/sbin/ip link set eth0 down"
        )

    facts = make_facts(
        sudo(3),
        kernel_link(at(16, 3, 0, 9), False),
        nm_carrier_lost(at(16, 3, 0, 15)),
        kernel_link(at(16, 3, 0, 26), True),
        sudo(4),
        kernel_link(at(16, 4, 0, 9), False),
        kernel_link(at(16, 4, 0, 26), True),
        kernel_link(at(16, 5, 0, 9), False),  # the third has no trigger before it
        kernel_link(at(16, 5, 0, 26), True),
    )
    _, findings = check_link.check_link(facts)
    flaps = by_id(findings, "link.flaps")
    assert "this host's own actions" in flaps.title
    assert not flaps.owner_must_act
    assert any(
        "local trigger before the drop" in e.text and "ip link set" in e.text
        for e in flaps.evidence
    )


def test_one_flap_is_news_three_in_a_day_is_an_emergency() -> None:
    one = make_facts(*night_lines(date(2026, 12, 17)))
    assert by_id(check_link.check_link(one)[1], "link.flaps").severity == "info"
    day = []
    for hour in (9, 12, 15):
        day += night_lines(date(2026, 12, 17), first_down=(hour, 0, 0))
    facts = make_facts(*day, now=at(17, 21, 0))
    assert by_id(check_link.check_link(facts)[1], "link.flaps").severity == "critical"
    two = make_facts(*nightly(range(15, 17)))
    assert by_id(check_link.check_link(two)[1], "link.flaps").severity == "warning"


def test_a_pattern_needs_three_days_to_be_called_one() -> None:
    facts = make_facts(*nightly(range(15, 17)))
    ids = [f.id for f in check_link.check_link(facts)[1]]
    assert "link.recurring-outage" not in ids


def test_three_to_four_days_is_a_warning_five_is_critical() -> None:
    four = make_facts(*nightly(range(12, 16)), now=at(16, 12, 0))
    assert by_id(check_link.check_link(four)[1], "link.recurring-outage").severity == "warning"
    five = make_facts(*nightly(range(11, 16)), now=at(16, 12, 0))
    assert by_id(check_link.check_link(five)[1], "link.recurring-outage").severity == "critical"


# ── the evening burst and what else happened in it ───────────────────────────
def test_a_burst_names_the_foreign_lease_that_came_with_it() -> None:
    drops = [(11, 13), (25, 4), (31, 51), (39, 16)]
    lines: list[str] = []
    for minute, second in drops:
        lines += [
            kernel_link(at(16, 18, minute, second), False),
            kernel_link(at(16, 18, minute, second) + timedelta(seconds=9), True),
        ]
    lines += nm_new_lease(at(16, 18, 25, 16), FOREIGN_IP)
    lines += [
        raw
        for n in range(1, 11)
        for raw in nm_new_lease(at(16, n, 0, 0), "192.0.2.56", acd_pending=False)
    ]
    facts = make_facts(*lines)
    _, findings = check_link.check_link(facts)
    burst = by_id(findings, "link.flap-burst")
    assert burst.severity == "warning" and "4 link drops" in burst.title
    text = "\n".join(e.text for e in burst.evidence)
    assert "foreign subnet" in text and FOREIGN_IP in text


def test_five_drops_in_a_burst_is_critical() -> None:
    lines: list[str] = []
    for minute in (0, 5, 10, 15, 20):
        lines += [
            kernel_link(at(16, 18, minute, 0), False),
            kernel_link(at(16, 18, minute, 3), True),
        ]
    assert by_id(check_link.check_link(make_facts(*lines))[1], "link.flap-burst").severity == (
        "critical"
    )


# ── what the journal and the NIC say when the wire is fine ───────────────────
def test_no_flaps_means_the_wire_is_ruled_out_with_the_proof() -> None:
    nic = hostnet.LinkState(IFACE, True, "up", 1000, "full", 3, 2, 1)
    info = hostnet.Ethtool(1000, "full", True, True, 1000, {"rx_errors": 0, "rx_crc_errors": 0})
    facts = make_facts(*nm_new_lease(at(16, 3, 0, 0), "192.0.2.56"), link=nic, ethtool=info)
    statuses, findings = check_link.check_link(facts)
    clean = by_id(findings, "link.clean")
    assert clean.confidence == "CONFIRMED" and clean.severity == "info"
    text = "\n".join(e.text for e in clean.evidence)
    assert "carrier_changes = 3" in text and "no frame errors" in text
    assert {s.name for s in statuses} == {"link-nic", "link-journal"}


def test_an_empty_journal_cannot_rule_the_wire_out() -> None:
    clean = by_id(check_link.check_link(make_facts())[1], "link.clean")
    assert clean.confidence == "INFERRED"


def test_carrier_down_now_is_critical() -> None:
    nic = hostnet.LinkState(IFACE, False, "down", None, None, 9, 4, 5)
    _, findings = check_link.check_link(make_facts(link=nic))
    down = by_id(findings, "link.carrier-down")
    assert down.severity == "critical" and down.confidence == "CONFIRMED" and down.owner_must_act
    assert "carrier = 0" in down.evidence[0].text and down.evidence[0].at is not None


def test_unreadable_journal_degrades_without_hiding_the_nic() -> None:
    facts = make_facts(
        parse=False, link=hostnet.LinkState(IFACE, False, "down", None, None, 1, 1, 1)
    )
    from router_cli.diagnostics.journal import JournalFacts

    facts.journal = JournalFacts(error="journalctl is not installed")
    statuses, findings = check_link.check_link(facts)
    status = {s.name: s for s in statuses}["link-journal"]
    assert status.status == "unavailable" and "journalctl" in status.detail
    assert [f.id for f in findings] == ["link.carrier-down"]


def test_a_partial_journal_says_so() -> None:
    facts = make_facts(*nightly(range(15, 17)))
    assert facts.journal is not None
    facts.journal.caveat = "this user sees only its own journal entries"
    statuses, _ = check_link.check_link(facts)
    status = {s.name: s for s in statuses}["link-journal"]
    assert status.status == "degraded" and "only its own" in status.detail


def test_no_interface_no_link_check() -> None:
    facts = make_facts(iface=None)
    statuses, findings = check_link.check_link(facts)
    assert [s.status for s in statuses] == ["unavailable"] and findings == []


# ── NIC health ───────────────────────────────────────────────────────────────
def test_a_gigabit_nic_at_100_megabits_points_at_the_cable() -> None:
    info = hostnet.Ethtool(100, "full", True, True, 1000, {})
    _, findings = check_link.check_link(make_facts(ethtool=info))
    slow = by_id(findings, "link.slow")
    assert slow.severity == "warning" and slow.confidence == "INFERRED" and slow.owner_must_act
    assert "100 Mb/s" in slow.title and "1000 Mb/s" in slow.title


def test_a_link_at_its_best_speed_is_fine_and_half_duplex_is_not() -> None:
    fine = hostnet.Ethtool(1000, "full", True, True, 1000, {})
    assert "link.slow" not in [f.id for f in check_link.check_link(make_facts(ethtool=fine))[1]]
    half = hostnet.Ethtool(100, "half", True, True, 100, {})
    assert by_id(check_link.check_link(make_facts(ethtool=half))[1], "link.half-duplex")


def test_error_counters_matter_only_when_they_are_many_and_not_negligible() -> None:
    noisy = hostnet.Ethtool(
        1000,
        "full",
        True,
        True,
        1000,
        {"rx_crc_errors": 400, "rx_errors": 400, "rx_packets": 90_000, "tx_packets": 80_000},
    )
    findings = check_link.check_link(make_facts(ethtool=noisy))[1]
    errors = by_id(findings, "link.errors")
    assert errors.severity == "warning" and "400" in errors.evidence[0].text
    few = hostnet.Ethtool(1000, "full", True, True, 1000, {"rx_errors": 3, "rx_packets": 1000})
    assert "link.errors" not in [f.id for f in check_link.check_link(make_facts(ethtool=few))[1]]
    huge = hostnet.Ethtool(
        1000, "full", True, True, 1000, {"rx_errors": 11, "rx_packets": 40_000_000_000}
    )
    assert "link.errors" not in [f.id for f in check_link.check_link(make_facts(ethtool=huge))[1]]


def test_speed_and_flow_control_changes_are_reported() -> None:
    facts = make_facts(
        kernel_link(at(15, 1, 0, 0), True, flow="rx/tx", speed="1Gbps/Full"),
        kernel_link(at(15, 2, 0, 0), False),
        kernel_link(at(15, 2, 0, 5), True, flow="rx/tx", speed="100Mbps/Full"),
        kernel_link(at(15, 3, 0, 0), False),
        kernel_link(at(15, 3, 0, 5), True, flow="off", speed="100Mbps/Full"),
    )
    _, findings = check_link.check_link(facts)
    changed = by_id(findings, "link.parameters-changed")
    assert changed.severity == "warning" and changed.owner_must_act
    assert "speed-drop" in changed.evidence[0].text


# ── the contract ─────────────────────────────────────────────────────────────
def test_every_finding_is_json_serialisable_with_timestamps_and_quotes() -> None:
    facts = make_facts(*nightly(range(1, 17)), days=17)
    for rank, finding in enumerate(check_link.check_link(facts)[1], start=1):
        data = json.loads(json.dumps(finding.to_dict(rank)))
        assert set(data) == {
            "rank", "id", "severity", "title", "confidence", "owner_must_act", "source",
            "next_check", "evidence",
        }  # fmt: skip
        assert data["evidence"] and all(
            set(e) == {"at", "source", "text"} for e in data["evidence"]
        )
    assert GATEWAY  # the synthetic LAN, kept in sync with the helpers
