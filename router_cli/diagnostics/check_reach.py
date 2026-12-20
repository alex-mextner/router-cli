"""check_reach — does traffic get where it should, how fast, and does DNS answer?

Only with active probes. One bounded ICMP burst per address (the gateway gets exactly one,
never a poll) and a few DNS queries per resolver:

- ``net.gateway-unreachable`` / ``net.gateway-lossy`` / ``net.gateway-slow``
- ``net.internet-unreachable`` / ``net.internet-lossy`` / ``net.internet-slow``
- ``net.host-unreachable``    the DHCP server, a LAN resolver or an extra ``--target`` is down
- ``dns.resolvers``           resolvers that fail, flake or crawl

A dead gateway explains a dead internet, so the second is not reported separately then.
Mesh nodes are probed in the same pass but judged by :mod:`.check_inventory`, which knows
what a node is supposed to be.
"""

from __future__ import annotations

import ipaddress

from .facts import Facts, vendor_text
from .findings import CheckStatus, Evidence, Finding, Severity, capped, iso
from .probes import DnsAnswer, PingStats

LOSS_WARN_PCT = 10.0  # one echo of ten
LOSS_CRITICAL_PCT = 50.0
LAN_AVG_WARN_MS = 30.0  # a wired LAN hop is 1-2 ms, Wi-Fi a few more
LAN_P95_WARN_MS = 100.0
INTERNET_LOSS_WARN_PCT = 20.0
INTERNET_AVG_WARN_MS = 150.0
DNS_SLOW_MS = 300.0

LAN_ADVICE = (
    "a wired LAN hop is normally 1-2 ms with no loss: look at the cable, the switch port and "
    "the gateway's CPU load"
)
WAN_ADVICE = (
    "loss or delay beyond the gateway is the ISP's or the line's; compare at another time of "
    "day with `router watch`"
)


def ping_text(stats: PingStats) -> str:
    """``10 echoes, 10 replies (0 % loss), rtt min/avg/max 0.9/1.4/4.8 ms`` or why not."""
    if stats.min_ms is None or stats.avg_ms is None or stats.max_ms is None:
        reason = f": {stats.error}" if stats.error else ""
        return f"{stats.sent} echoes, no reply{reason}"
    return (
        f"{stats.sent} echoes, {stats.received} replies ({stats.loss_pct:.0f} % loss), "
        f"rtt min/avg/max {stats.min_ms:.1f}/{stats.avg_ms:.1f}/{stats.max_ms:.1f} ms"
    )


def check_reach(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    if not facts.active:
        skipped = "--no-active: nothing was sent"
        return [
            CheckStatus("reachability", "skipped", skipped),
            CheckStatus("dns", "skipped", skipped),
        ], []
    probed = {ip: s for ip, s in facts.pings.items() if facts.roles.get(ip) != "mesh-node"}
    reach = CheckStatus(
        "reachability",
        "ran" if probed else "unavailable",
        f"{len(probed)} address(es) probed" if probed else "nothing to probe (no gateway)",
    )
    dns_status, dns_findings = _dns(facts)
    return [reach, dns_status], _hosts(facts, probed) + dns_findings


# ── hosts ────────────────────────────────────────────────────────────────────
def _with_role(facts: Facts, probed: dict[str, PingStats], role: str) -> list[str]:
    return [ip for ip, r in facts.roles.items() if r == role and ip in probed]


def _evidence(facts: Facts, ip: str, stats: PingStats) -> list[Evidence]:
    stamp = iso(facts.now)
    lines = [Evidence(ping_text(stats), at=stamp, source="icmp")]
    entry = facts.neighbour(ip)
    if entry is not None:
        text = f"ip neigh: {ip} {entry.state} ({vendor_text(facts, entry.mac)})"
        lines.append(Evidence(text, at=stamp, source="ip neigh"))
    return lines


def _hosts(facts: Facts, probed: dict[str, PingStats]) -> list[Finding]:
    internet = _with_role(facts, probed, "internet")
    gateway_dead = any(not probed[ip].alive for ip in _with_role(facts, probed, "gateway"))
    findings: list[Finding] = []
    for ip, stats in probed.items():
        role = facts.roles.get(ip, "target")
        evidence = _evidence(facts, ip, stats)
        if role == "gateway":
            findings += _gateway(facts, ip, stats, evidence, [probed[i] for i in internet])
        elif role == "internet":
            findings += [] if gateway_dead else _internet(ip, stats, evidence)
        elif not stats.alive:
            findings.append(_host_down(ip, role, evidence))
    return findings


def _gateway(
    facts: Facts, ip: str, stats: PingStats, evidence: list[Evidence], internet: list[PingStats]
) -> list[Finding]:
    if stats.alive:
        return _quality(
            stats, evidence, "net.gateway", f"The gateway {ip}", LOSS_WARN_PCT, LAN_AVG_WARN_MS,
            LAN_ADVICE,
        )  # fmt: skip
    stamp = iso(facts.now)
    evidence = [
        *evidence,
        *(
            Evidence(
                f"the internet target {other.target} does not answer either: {ping_text(other)}",
                at=stamp,
                source="icmp",
            )
            for other in internet
            if not other.alive
        ),
    ]
    return [
        Finding(
            id="net.gateway-unreachable",
            severity="critical",
            title=f"The gateway {ip} does not answer: everything beyond it is cut off",
            evidence=tuple(evidence),
            confidence="CONFIRMED",
            next_check="check the gateway's power and its cable; "
            "`router watch --for 5m` shows when it comes back",
            owner_must_act=True,
        )
    ]


def _internet(ip: str, stats: PingStats, evidence: list[Evidence]) -> list[Finding]:
    if stats.alive:
        return _quality(
            stats, evidence, "net.internet", f"The route to {ip}", INTERNET_LOSS_WARN_PCT,
            INTERNET_AVG_WARN_MS, WAN_ADVICE,
        )  # fmt: skip
    return [
        Finding(
            id="net.internet-unreachable",
            severity="critical",
            title=f"The internet is unreachable: {ip} does not answer, the gateway does",
            evidence=tuple(evidence),
            confidence="CONFIRMED",
            next_check="the fault is on the WAN side of the gateway (modem, ISP): check the "
            "gateway's WAN status and, for a modem, its line sync",
            owner_must_act=True,
        )
    ]


def _host_down(ip: str, role: str, evidence: list[Evidence]) -> Finding:
    critical = role == "dhcp-server"
    what = {"dhcp-server": "The DHCP server", "dns": "The resolver"}.get(role, "The host")
    consequence = ": new leases and renewals fail while it is down" if critical else ""
    return Finding(
        id="net.host-unreachable",
        severity="critical" if critical else "warning",
        title=f"{what} {ip} does not answer{consequence}",
        evidence=tuple(evidence),
        confidence="CONFIRMED",
        next_check=f"check that {ip} is powered and plugged in; `ping -c3 {ip}`",
        owner_must_act=True,
    )


def _quality(
    stats: PingStats,
    evidence: list[Evidence],
    prefix: str,
    subject: str,
    loss_warn: float,
    avg_warn: float,
    advice: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if stats.loss_pct >= loss_warn:
        severity: Severity = "critical" if stats.loss_pct >= LOSS_CRITICAL_PCT else "warning"
        findings.append(
            Finding(
                id=f"{prefix}-lossy",
                severity=severity,
                title=f"{subject} loses {stats.loss_pct:.0f} % of its pings",
                evidence=tuple(evidence),
                confidence="CONFIRMED",
                next_check=advice,
                owner_must_act=True,
            )
        )
    avg, p95 = stats.avg_ms, stats.p95_ms
    spiky = prefix == "net.gateway" and p95 is not None and p95 >= LAN_P95_WARN_MS
    if avg is not None and (avg >= avg_warn or spiky):
        tail = f", {p95:.0f} ms at the 95th percentile" if p95 is not None else ""
        findings.append(
            Finding(
                id=f"{prefix}-slow",
                severity="warning",
                title=f"{subject} answers slowly: {avg:.0f} ms on average{tail}",
                evidence=tuple(evidence),
                confidence="CONFIRMED",
                next_check=advice,
            )
        )
    return findings


# ── DNS ──────────────────────────────────────────────────────────────────────
def _label(facts: Facts, server: str) -> str:
    if server == facts.gateway:
        return "the gateway"
    if ipaddress.IPv4Address(server).is_loopback:
        return "the local stub"
    return "resolver"


def _average(answers: list[DnsAnswer]) -> float | None:
    rtts = [a.rtt_ms for a in answers if a.ok and a.rtt_ms is not None]
    return sum(rtts) / len(rtts) if rtts else None


def _server_line(facts: Facts, server: str, answers: list[DnsAnswer]) -> str:
    ok = sum(1 for a in answers if a.ok)
    text = f"{server} ({_label(facts, server)}): {ok}/{len(answers)} answered"
    average = _average(answers)
    if average is not None:
        text += f", {average:.0f} ms on average"
    failures = [f"{a.name}: {a.error or 'failed'}" for a in answers if not a.ok]
    return text + ("; " + "; ".join(failures) if failures else "")


def _grade(answers: list[DnsAnswer]) -> str:
    """ "broken" (nothing answered), "flaky" (some failed), "slow" or "fine"."""
    if not any(a.ok for a in answers):
        return "broken"
    if not all(a.ok for a in answers):
        return "flaky"
    average = _average(answers)
    return "slow" if average is not None and average >= DNS_SLOW_MS else "fine"


def _dns(facts: Facts) -> tuple[CheckStatus, list[Finding]]:
    by_server: dict[str, list[DnsAnswer]] = {}
    for answer in facts.dns:
        by_server.setdefault(answer.server, []).append(answer)
    if not by_server:
        return CheckStatus("dns", "unavailable", "no resolver found to ask"), []
    status = CheckStatus("dns", "ran", f"{len(facts.dns)} queries to {len(by_server)} resolver(s)")
    grades = {server: _grade(answers) for server, answers in by_server.items()}
    if set(grades.values()) == {"fine"}:
        return status, []
    stamp = iso(facts.now)
    lines = [
        Evidence(_server_line(facts, server, answers), at=stamp, source="dns")
        for server, answers in by_server.items()
    ]
    return status, [_dns_finding(grades, lines)]


def _dns_finding(grades: dict[str, str], lines: list[Evidence]) -> Finding:
    def servers(grade: str) -> list[str]:
        return [s for s, g in grades.items() if g == grade]

    everything = len(servers("broken")) == len(grades)
    parts = {
        "broken": "gave no answer",
        "flaky": "failed some queries",
        "slow": f"took over {DNS_SLOW_MS:.0f} ms on average",
    }
    summary = "; ".join(
        f"{', '.join(servers(g))} {text}" for g, text in parts.items() if servers(g)
    )
    worst = next(servers(g) for g in parts if servers(g))[0]
    return Finding(
        id="dns.resolvers",
        severity="critical" if everything else "warning",
        title="No DNS resolver answers: names do not resolve"
        if everything
        else f"DNS is degraded: {summary}",
        evidence=capped(lines, "resolvers"),
        confidence="CONFIRMED",
        next_check=f"`dig @{worst} example.com` from this host; `resolvectl status` shows which "
        "resolver the system tries first",
        owner_must_act=everything,
    )
