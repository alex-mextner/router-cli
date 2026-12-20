"""check_link — is the wire healthy, and if the link keeps dropping, whose doing is it?

Questions, each a finding when the answer is not "fine":

- ``link.carrier-down``       no carrier on the NIC right now
- ``link.flaps``              how often the carrier was lost, and whether the link partner or
                              this host did it (see :mod:`.link`)
- ``link.recurring-outage``   the same time of day on several days: something scheduled
- ``link.flap-burst``         several losses within half an hour (and what else happened then)
- ``link.parameters-changed`` the link came back slower, or with other flow control/duplex
- ``link.slow``               negotiated below what the NIC supports
- ``link.half-duplex``        half duplex with auto-negotiation on
- ``link.errors``             damaged frames in the NIC's counters
- ``link.clean``              (info) nothing lost in the window, so the wire is ruled out
"""

from __future__ import annotations

import itertools
from datetime import timedelta

from ..durations import human_duration
from . import dhcp, link, patterns
from .facts import Facts, clock, day_clock
from .findings import (
    CheckStatus,
    Confidence,
    Evidence,
    Finding,
    Severity,
    capped,
    evidence_at,
    iso,
)
from .hostnet import ERROR_COUNTERS, Ethtool
from .journal import LeaseEvent, LinkEvent

CRITICAL_RECENT = 3  # this many carrier losses in the last 24 h is an emergency
CRITICAL_DAYS = 5  # a recurrence on this many days is an established schedule
MIN_ERRORS = 10  # damaged frames before the counters mean anything
MIN_ERROR_RATIO = 1e-6  # ... and a share of the traffic that is not negligible
LEASE_NEAR_S = 300.0  # a lease this close to a burst is part of the same story

WHO_PEER = "the other end of the cable dropped it, not this host"
WHO_PEER_GUESS = "probably the other end of the cable dropped it"
WHO_LOCAL = "this host's own actions did it"
WHO_UNKNOWN = "cause unclear"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def episode_text(episode: link.Episode) -> str:
    first = episode.events[0]
    parts = [f"Down {clock(first.at)}"]
    for earlier, event in itertools.pairwise(episode.events):
        gap = (event.at - earlier.at).total_seconds()
        parts.append(f"{'Up' if event.up else 'Down'} +{gap:.1f} s")
    text = " → ".join(parts)
    if episode.duration_s is None:
        return f"{text} (no Up logged after it)"
    return f"{text} (carrier down {episode.duration_s:.1f} s)"


def event_text(event: LinkEvent) -> str:
    return event.line.quote()


def check_link(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    if facts.iface is None:
        return [CheckStatus("link", "unavailable", "no default-route interface")], []
    statuses, findings = _nic(facts)
    findings += _ethtool(facts)
    journal = facts.journal
    if journal is None or journal.error:
        reason = journal.error if journal else "the journal was not read"
        return [*statuses, CheckStatus("link-journal", "unavailable", str(reason))], findings
    window = human_duration((facts.now - facts.since).total_seconds())
    statuses.append(
        CheckStatus(
            "link-journal",
            "degraded" if journal.caveat else "ran",
            journal.caveat or f"{journal.lines} relevant journal lines in the last {window}",
        )
    )
    return statuses, findings + _flaps(facts, window)


# ── the NIC right now ────────────────────────────────────────────────────────
def _nic(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    nic = facts.link
    if nic is None or (nic.carrier is None and nic.operstate is None):
        detail = f"/sys/class/net/{facts.iface} unreadable"
        return [CheckStatus("link-nic", "unavailable", detail)], []
    state = {True: "up", False: "down", None: "?"}[nic.carrier]
    bits = [f"carrier {state}"]
    if nic.speed_mbps:
        bits.append(f"{nic.speed_mbps} Mb/s {nic.duplex or ''}".strip())
    if nic.changes is not None:
        bits.append(f"{nic.changes} carrier changes since boot")
    status = CheckStatus("link-nic", "ran", ", ".join(bits))
    return [status], _carrier_now(facts) if nic.carrier is False else []


def _carrier_now(facts: Facts) -> list[Finding]:
    assert facts.link is not None
    text = f"/sys/class/net/{facts.iface}/carrier = 0 (operstate {facts.link.operstate})"
    return [
        Finding(
            id="link.carrier-down",
            severity="critical",
            title=f"{facts.iface} has no carrier right now: the cable is dead or nothing answers",
            evidence=(Evidence(text=text, at=iso(facts.now), source="sysfs"),),
            confidence="CONFIRMED",
            next_check="check the cable, the port LEDs and that the other end has power; "
            "`router watch --for 5m` shows when it comes back",
            owner_must_act=True,
        )
    ]


def _ethtool(facts: Facts) -> list[Finding]:
    info = facts.ethtool
    if info is None:
        return []
    return [*_negotiation(facts, info), *_error_counters(facts, info)]


def _negotiation(facts: Facts, info: Ethtool) -> list[Finding]:
    if not info.link_detected:
        return []
    findings: list[Finding] = []
    if info.speed_mbps and info.max_speed_mbps and info.speed_mbps < info.max_speed_mbps:
        findings.append(_slow(facts, info))
    if info.duplex == "half" and info.autoneg:
        findings.append(
            Finding(
                id="link.half-duplex",
                severity="warning",
                title=f"{facts.iface} runs half duplex with auto-negotiation on",
                evidence=(Evidence(f"ethtool {facts.iface}: Duplex Half", source="ethtool"),),
                confidence="CONFIRMED",
                next_check="a duplex mismatch: set the other end to auto-negotiate too",
                owner_must_act=True,
            )
        )
    return findings


def _slow(facts: Facts, info: Ethtool) -> Finding:
    autoneg = "on" if info.autoneg else "off"
    return Finding(
        id="link.slow",
        severity="warning",
        title=(
            f"{facts.iface} negotiated {info.speed_mbps} Mb/s but the NIC supports "
            f"{info.max_speed_mbps} Mb/s"
        ),
        evidence=(
            Evidence(
                f"ethtool {facts.iface}: Speed {info.speed_mbps} Mb/s, supported modes up to "
                f"{info.max_speed_mbps} Mb/s, auto-negotiation {autoneg}",
                source="ethtool",
            ),
        ),
        confidence="INFERRED",
        next_check="reseat or replace the patch cable (one bad pair drops a gigabit link to "
        "100 Mb/s) and try another port on the other end",
        owner_must_act=True,
    )


def _error_counters(facts: Facts, info: Ethtool) -> list[Finding]:
    bad = {k: v for k, v in info.counters.items() if k in ERROR_COUNTERS and v > 0}
    total = sum(bad.values())
    packets = sum(v for k, v in info.counters.items() if k in ("rx_packets", "tx_packets"))
    if total < MIN_ERRORS or (packets and total / packets < MIN_ERROR_RATIO):
        return []
    top = ", ".join(f"{k} {v}" for k, v in sorted(bad.items(), key=lambda kv: -kv[1])[:5])
    return [
        Finding(
            id="link.errors",
            severity="warning",
            title=f"{facts.iface} counts damaged or lost frames ({total})",
            evidence=(
                Evidence(
                    f"ethtool -S: {top} of {packets} packets since the driver loaded",
                    source="ethtool",
                ),
            ),
            confidence="INFERRED",
            next_check="a growing CRC/alignment count points at the cable or a port: note the "
            "numbers, replace the cable, compare tomorrow",
            owner_must_act=True,
        )
    ]


def _counters_clean(facts: Facts) -> Evidence | None:
    info = facts.ethtool
    if info is None or not any(k in info.counters for k in ERROR_COUNTERS):
        return None
    if any(info.counters.get(k, 0) for k in ERROR_COUNTERS):
        return None
    return Evidence(
        f"ethtool -S {facts.iface}: no frame errors (rx/tx errors, CRC, alignment, aborts all 0): "
        "the NIC and the cable look healthy",
        source="ethtool",
    )


# ── what the journal says ────────────────────────────────────────────────────
def _flaps(facts: Facts, window: str) -> list[Finding]:
    journal = facts.journal
    assert journal is not None
    episodes = link.build_episodes(journal.links, journal.markers)
    if not episodes:
        return _clean(facts, window)
    causes = [link.classify(e, journal.reactions, journal.triggers) for e in episodes]
    return [
        _flap_finding(facts, window, episodes, causes),
        *_recurring(facts, episodes),
        *_bursts(facts, episodes),
        *_parameters(facts),
    ]


def _clean(facts: Facts, window: str) -> list[Finding]:
    journal = facts.journal
    assert journal is not None
    nic = facts.link
    evidence = [
        Evidence(
            f"no carrier loss of {facts.iface} in the kernel log of the last {window}",
            source="journal",
        )
    ]
    if nic is not None and nic.changes is not None:
        text = f"/sys/class/net/{facts.iface}/carrier_changes = {nic.changes} since boot"
        evidence.append(Evidence(text, source="sysfs"))
    counters = _counters_clean(facts)
    if counters:
        evidence.append(counters)
    sure = not (journal.caveat or journal.lines == 0)
    return [
        Finding(
            id="link.clean",
            severity="info",
            title=f"{facts.iface} kept its link for the whole window: the wire is ruled out",
            evidence=tuple(evidence),
            confidence="CONFIRMED" if sure else "INFERRED",
            next_check="if the network still drops, look past the NIC: `router watch --for 10m` "
            "separates the gateway, the WAN and DNS",
        )
    ]


def _verdict(summary: link.CauseSummary) -> tuple[str, str, bool]:
    """(who did it, what to do next, is that settled by the journal)."""
    peer = summary.peer_confirmed + summary.peer_inferred
    settled = (summary.peer_confirmed + summary.local) * 2 >= summary.total
    if summary.local * 2 > summary.total:
        return (
            WHO_LOCAL,
            "read the journal around the first episode — the trigger line is quoted above — "
            "and stop whatever runs `ip link`/NetworkManager/ethtool at that moment",
            settled,
        )
    if not peer:
        return WHO_UNKNOWN, "re-run after the next occurrence", settled
    return (
        WHO_PEER if settled else WHO_PEER_GUESS,
        "find the device on the other end (switch, router, mesh node) and look for a "
        "scheduled reboot, auto-update or crash there; `router watch --for 10m` across the "
        "next occurrence shows what else goes dark with it",
        settled,
    )


def _severity(facts: Facts, episodes: list[link.Episode]) -> Severity:
    recent = [e for e in episodes if (facts.now - e.start) <= timedelta(hours=24)]
    if len(recent) >= CRITICAL_RECENT:
        return "critical"
    return "info" if len(episodes) == 1 else "warning"


def _cause_evidence(summary: link.CauseSummary, causes: list[link.Cause]) -> list[Evidence]:
    lines: list[Evidence] = []
    if summary.peer_confirmed + summary.peer_inferred:
        lag = ""
        if summary.median_lag_s is not None:
            lag = f" (median {summary.median_lag_s:.1f} s after the kernel)"
        unproven = ""
        if summary.peer_inferred:
            unproven = (
                f"; {summary.peer_inferred} had no manager reaction logged either, so only "
                "the missing trigger speaks"
            )
        lines.append(
            Evidence(
                f"the network manager reacted AFTER the kernel's report in "
                f"{summary.peer_confirmed} of {summary.total} episodes{lag} and no local "
                f"trigger (deactivation, ip link, suspend, driver reset) was logged in the "
                f"{link.LEAD_S:g} s before{unproven}",
                source="journal",
            )
        )
    first_local = next((c for c in causes if c.verdict == "local" and c.triggers), None)
    if first_local is not None:
        trigger = first_local.triggers[0]
        text = f"local trigger before the drop: {trigger.line.quote()}"
        lines.append(evidence_at(trigger.at, text, "journal"))
    return lines


def _latest_evidence(episodes: list[link.Episode], causes: list[link.Cause]) -> list[Evidence]:
    latest, cause = episodes[-1], causes[-1]
    lines = [evidence_at(latest.start, event_text(latest.events[0]), "journal:kernel")]
    if cause.reaction is not None:
        lines.append(evidence_at(cause.reaction.at, cause.reaction.line.quote(), "journal"))
    shown = list(reversed(episodes))[:3]
    lines += [evidence_at(e.start, episode_text(e), "journal:kernel") for e in shown]
    if len(episodes) > len(shown):
        older = len(episodes) - len(shown)
        lines.append(Evidence(f"... {older} older episodes in the window", source="summary"))
    return lines


def _flap_finding(
    facts: Facts, window: str, episodes: list[link.Episode], causes: list[link.Cause]
) -> Finding:
    summary = link.summarize_causes(causes)
    n = len(episodes)
    down = sum(e.duration_s or 0.0 for e in episodes)
    who, action, settled = _verdict(summary)
    lines = [
        Evidence(
            f"{_plural(n, 'episode')} ({_plural(sum(e.bounces for e in episodes), 'drop')}), "
            f"carrier down {human_duration(down)} in total, between "
            f"{day_clock(episodes[0].start)} and {day_clock(episodes[-1].start)}",
            source="journal:kernel",
        ),
        *_cause_evidence(summary, causes),
    ]
    counters = _counters_clean(facts)
    if counters is not None:
        lines.append(counters)
    lines += _latest_evidence(episodes, causes)
    confidence: Confidence = "CONFIRMED" if settled else "INFERRED"
    return Finding(
        id="link.flaps",
        severity=_severity(facts, episodes),
        title=f"{facts.iface} lost its link {_plural(n, 'time')} in the last {window}: {who}",
        evidence=capped(lines, "lines"),
        confidence=confidence,
        next_check=action,
        owner_must_act=summary.local * 2 <= summary.total,
    )


# ── the same time every day ──────────────────────────────────────────────────
def _recurring(facts: Facts, episodes: list[link.Episode]) -> list[Finding]:
    found = patterns.find_recurrence([e.start for e in episodes], now=facts.now)
    return [_recurrence_finding(facts, rec, episodes) for rec in found]


def _shape_text(shape: link.Shape, centre: str) -> str:
    def step(s: link.Step) -> str:
        spread = f" ({s.min_s:.0f}-{s.max_s:.0f})" if s.max_s - s.min_s >= 1.5 else ""
        return f"{s.event.capitalize()} +{s.median_s:.1f} s{spread}"

    total = ""
    if shape.total_median_s is not None:
        total = f", {shape.total_median_s:.0f} s of carrier loss each time"
    return " → ".join([f"Down {centre}", *(step(s) for s in shape.steps)]) + total


def _recurrence_evidence(
    rec: patterns.Recurrence, group: list[link.Episode], centre: str
) -> list[Evidence]:
    days = len(rec.dates)
    lines = [
        Evidence(
            f"{days} days, {rec.dates[0]} to {rec.dates[-1]}, always within "
            f"+-{max(rec.spread_s, 1):.0f} s of {centre} (local clock)",
            source="journal:kernel",
        )
    ]
    shape = link.episode_shape(group)
    if shape is not None:
        lines.append(
            Evidence(
                f"typical sequence in {shape.episodes} of {days} days: "
                f"{_shape_text(shape, centre)}: a device rebooting upstream looks exactly "
                "like this",
                source="journal:kernel",
            )
        )
    if rec.absent_dates:
        gaps = ", ".join(str(d) for d in rec.absent_dates[:6])
        more = " ..." if len(rec.absent_dates) > 6 else ""
        lines.append(
            Evidence(
                f"not seen on {gaps}{more} (this host powered off, or whatever it was stopped)",
                source="journal",
            )
        )
    first, last = group[0], group[-1]
    lines.append(evidence_at(first.start, event_text(first.events[0]), "journal:kernel"))
    lines.append(evidence_at(last.start, event_text(last.events[0]), "journal:kernel"))
    return lines


def _recurrence_finding(
    facts: Facts, rec: patterns.Recurrence, episodes: list[link.Episode]
) -> Finding:
    days = len(rec.dates)
    by_start = {e.start: e for e in episodes}
    group = [by_start[m] for m in rec.members if m in by_start]
    centre = patterns.clock_text(rec.time_of_day_s)
    return Finding(
        id="link.recurring-outage",
        severity="critical" if days >= CRITICAL_DAYS else "warning",
        title=(
            f"{facts.iface} loses its link at about {centre} on {days} separate days: "
            "it looks scheduled"
        ),
        evidence=capped(_recurrence_evidence(rec, group, centre), "lines"),
        confidence="CONFIRMED",
        next_check=(
            f"find what runs at {centre} on the device at the other end of the cable "
            "(scheduled reboot, firmware auto-update, power timer); a second wired host "
            "dropping at the same second proves the shared upstream"
        ),
        owner_must_act=True,
    )


# ── several drops in a short stretch ─────────────────────────────────────────
def _bursts(facts: Facts, episodes: list[link.Episode]) -> list[Finding]:
    journal = facts.journal
    assert journal is not None
    foreign = [
        lease
        for run in dhcp.analyse_leases(journal.leases, facts.network).foreign
        for lease in run.leases
    ]
    found = patterns.find_bursts([e.start for e in episodes])[:3]
    return [_burst_finding(burst, episodes, foreign) for burst in found]


def _leases_near(burst: patterns.Burst, leases: list[LeaseEvent]) -> list[LeaseEvent]:
    span = (burst.end - burst.start).total_seconds()
    return [
        lease
        for lease in leases
        if -LEASE_NEAR_S <= (lease.at - burst.start).total_seconds() <= span + LEASE_NEAR_S
    ]


def _burst_finding(
    burst: patterns.Burst, episodes: list[link.Episode], foreign: list[LeaseEvent]
) -> Finding:
    members = [e for e in episodes if burst.start <= e.start <= burst.end]
    span = human_duration((burst.end - burst.start).total_seconds())
    lines = [
        Evidence(
            f"{burst.count} carrier losses between {day_clock(burst.start)} and "
            f"{clock(burst.end)} ({span})",
            source="journal:kernel",
        )
    ]
    lines += [evidence_at(e.start, episode_text(e), "journal:kernel") for e in members[:5]]
    lines += [
        evidence_at(
            lease.at,
            f"in the same stretch this host took a lease in a foreign subnet: {lease.line.quote()}",
            "journal",
        )
        for lease in _leases_near(burst, foreign)
    ]
    return Finding(
        id="link.flap-burst",
        severity="critical" if burst.count >= 5 else "warning",
        title=f"{burst.count} link drops within {span} around {day_clock(burst.start)}",
        evidence=capped(lines, "lines"),
        confidence="INFERRED",
        next_check=(
            "bursts look like someone working on cables, ports or router settings, or a unit "
            "stuck in a reboot loop: ask what changed then (a router or node switched mode, a "
            "cable re-plugged)"
        ),
        owner_must_act=True,
    )


# ── what changed when the link came back ─────────────────────────────────────
def _params(event: LinkEvent) -> str:
    speed = f"{event.speed_mbps} Mb/s" if event.speed_mbps else "speed ?"
    duplex = f" {event.duplex}" if event.duplex else ""
    return f"{speed}{duplex}, flow control {event.flow_control or '?'}"


def _parameters(facts: Facts) -> list[Finding]:
    journal = facts.journal
    assert journal is not None
    changes = link.parameter_changes(journal.links)
    if not changes:
        return []
    lines = [
        evidence_at(c.at, f"{c.kind}: {_params(c.before)} → {_params(c.after)}", "journal:kernel")
        for c in changes[-6:]
    ]
    drop = any(c.kind in ("speed-drop", "duplex") for c in changes)
    plural = "s" if len(changes) != 1 else ""
    return [
        Finding(
            id="link.parameters-changed",
            severity="warning" if drop else "info",
            title=(
                f"{facts.iface} came back with different link parameters "
                f"({len(changes)} change{plural})"
            ),
            evidence=tuple(lines),
            confidence="INFERRED",
            next_check="a different speed or flow control means a different cable, port or link "
            "partner than before; a speed drop usually means a bad pair in the cable",
            owner_must_act=drop,
        )
    ]
