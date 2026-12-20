"""Reachability, loss, latency and DNS findings."""

from __future__ import annotations

from diag_helpers import DHCP_SERVER, GATEWAY, IFACE, make_facts

from router_cli.diagnostics import check_reach, hostnet
from router_cli.diagnostics.facts import INTERNET_TARGET
from router_cli.diagnostics.findings import Finding
from router_cli.diagnostics.probes import DnsAnswer, PingStats


def good(ip: str, avg: float = 1.4, count: int = 10) -> PingStats:
    return PingStats(ip, count, count, tuple(avg + (i % 3) * 0.2 for i in range(count)))


def lossy(ip: str, received: int, count: int = 10) -> PingStats:
    return PingStats(ip, count, received, tuple([1.5] * received))


def dead(ip: str, error: str | None = None) -> PingStats:
    return PingStats(ip, 10, 0, (), error)


def run(**kwargs: object) -> tuple[dict[str, str], list[Finding]]:
    facts = make_facts(active=True, parse=False, **kwargs)
    statuses, findings = check_reach.check_reach(facts)
    return {s.name: s.status for s in statuses}, findings


def ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


ROLES = {GATEWAY: "gateway", INTERNET_TARGET: "internet"}


def test_without_active_probes_nothing_is_judged() -> None:
    facts = make_facts(active=False, parse=False)
    statuses, findings = check_reach.check_reach(facts)
    assert [(s.name, s.status) for s in statuses] == [
        ("reachability", "skipped"),
        ("dns", "skipped"),
    ]
    assert findings == []


def test_a_healthy_network_has_no_reachability_finding() -> None:
    pings = {GATEWAY: good(GATEWAY), INTERNET_TARGET: good(INTERNET_TARGET, 12.0)}
    states, findings = run(pings=pings, roles=ROLES)
    assert states["reachability"] == "ran" and findings == []


def test_a_dead_gateway_is_critical_and_hides_the_dead_internet_it_causes() -> None:
    pings = {GATEWAY: dead(GATEWAY, "host unreachable"), INTERNET_TARGET: dead(INTERNET_TARGET)}
    neighbours = [hostnet.Neighbour(GATEWAY, IFACE, None, "FAILED", 6, 10, 3600, 10)]
    _, findings = run(pings=pings, roles=ROLES, neighbours=neighbours)
    assert ids(findings) == ["net.gateway-unreachable"]
    gateway = findings[0]
    assert gateway.severity == "critical" and gateway.confidence == "CONFIRMED"
    text = "\n".join(e.text for e in gateway.evidence)
    assert "no reply: host unreachable" in text and "FAILED" in text
    assert "internet target 1.1.1.1 does not answer either" in text


def test_a_dead_internet_behind_a_live_gateway_points_at_the_wan() -> None:
    pings = {GATEWAY: good(GATEWAY), INTERNET_TARGET: dead(INTERNET_TARGET)}
    _, findings = run(pings=pings, roles=ROLES)
    (found,) = findings
    assert found.id == "net.internet-unreachable" and found.severity == "critical"
    assert "WAN side" in found.next_check and found.owner_must_act


def test_loss_on_the_gateway_is_graded() -> None:
    _, one_lost = run(pings={GATEWAY: lossy(GATEWAY, 9)}, roles=ROLES)
    assert [(f.id, f.severity) for f in one_lost] == [("net.gateway-lossy", "warning")]
    _, half_lost = run(pings={GATEWAY: lossy(GATEWAY, 5)}, roles=ROLES)
    assert half_lost[0].severity == "critical" and "50 %" in half_lost[0].title


def test_a_slow_gateway_is_a_warning_with_the_percentile() -> None:
    slow = PingStats(GATEWAY, 10, 10, tuple([40.0] * 10))
    _, findings = run(pings={GATEWAY: slow}, roles=ROLES)
    (found,) = findings
    assert found.id == "net.gateway-slow" and "40 ms on average" in found.title
    spiky = PingStats(GATEWAY, 10, 10, (1.0,) * 9 + (180.0,))
    _, findings = run(pings={GATEWAY: spiky}, roles=ROLES)
    assert ids(findings) == ["net.gateway-slow"] and "95th percentile" in findings[0].title


def test_internet_thresholds_are_looser_than_the_lans() -> None:
    mild = PingStats(INTERNET_TARGET, 10, 10, tuple([80.0] * 10))
    assert run(pings={INTERNET_TARGET: mild}, roles=ROLES)[1] == []
    crawling = PingStats(INTERNET_TARGET, 10, 10, tuple([220.0] * 10))
    assert ids(run(pings={INTERNET_TARGET: crawling}, roles=ROLES)[1]) == ["net.internet-slow"]
    flaky = lossy(INTERNET_TARGET, 7)
    assert ids(run(pings={INTERNET_TARGET: flaky}, roles=ROLES)[1]) == ["net.internet-lossy"]


def test_the_dhcp_server_down_is_critical_a_resolver_or_target_a_warning() -> None:
    pings = {
        DHCP_SERVER: dead(DHCP_SERVER),
        "192.0.2.53": dead("192.0.2.53"),
        "192.0.2.99": dead("192.0.2.99"),
    }
    roles = {DHCP_SERVER: "dhcp-server", "192.0.2.53": "dns", "192.0.2.99": "target"}
    _, findings = run(pings=pings, roles=roles)
    by_title = {f.title.split()[1]: f for f in findings}
    assert by_title["DHCP"].severity == "critical" and "renewals fail" in by_title["DHCP"].title
    assert by_title["resolver"].severity == "warning" and by_title["host"].severity == "warning"


def test_mesh_nodes_are_left_to_the_mesh_check() -> None:
    pings = {"192.0.2.13": dead("192.0.2.13")}
    states, findings = run(pings=pings, roles={"192.0.2.13": "mesh-node"})
    assert findings == [] and states["reachability"] == "unavailable"


# ── DNS ──────────────────────────────────────────────────────────────────────
def answer(server: str, name: str, ms: float | None = 20.0, error: str | None = None) -> DnsAnswer:
    ok = error is None
    return DnsAnswer(
        server,
        name,
        ok,
        ms if ok or error not in ("timeout",) else None,
        0 if ok else None,
        1 if ok else 0,
        error,
    )


def test_healthy_dns_is_quiet_and_timed() -> None:
    answers = [answer(GATEWAY, n) for n in ("a.example", "b.example")]
    states, findings = run(dns=answers)
    assert states["dns"] == "ran" and findings == []


def test_one_resolver_down_of_two_is_a_warning() -> None:
    answers = [
        answer(GATEWAY, "a.example", None, "timeout"),
        answer(GATEWAY, "b.example", None, "timeout"),
        answer("1.1.1.1", "a.example"),
        answer("1.1.1.1", "b.example"),
    ]
    _, findings = run(dns=answers)
    (found,) = findings
    assert found.id == "dns.resolvers" and found.severity == "warning"
    assert GATEWAY in found.title and "gave no answer" in found.title
    text = "\n".join(e.text for e in found.evidence)
    assert f"{GATEWAY} (the gateway): 0/2 answered" in text and "a.example: timeout" in text
    assert "1.1.1.1 (resolver): 2/2 answered, 20 ms on average" in text
    assert found.next_check.startswith(f"`dig @{GATEWAY}")


def test_every_resolver_down_is_critical() -> None:
    answers = [
        answer(GATEWAY, "a.example", None, "timeout"),
        answer("1.1.1.1", "a.example", None, "SERVFAIL"),
    ]
    _, findings = run(dns=answers)
    assert findings[0].severity == "critical" and "names do not resolve" in findings[0].title
    assert findings[0].owner_must_act


def test_partial_failures_and_slowness_are_degradation() -> None:
    flaky = [answer("1.1.1.1", "a.example"), answer("1.1.1.1", "b.example", None, "SERVFAIL")]
    assert "failed some queries" in run(dns=flaky)[1][0].title
    slow = [answer("1.1.1.1", "a.example", 450.0), answer("1.1.1.1", "b.example", 500.0)]
    assert "took over 300 ms" in run(dns=slow)[1][0].title


def test_the_local_stub_is_named_as_such() -> None:
    _, findings = run(dns=[answer("127.0.0.53", "a.example", None, "timeout")])
    assert "the local stub" in findings[0].evidence[0].text


def test_no_resolver_to_ask_is_unavailable_not_failing() -> None:
    states, findings = run(dns=[])
    assert states["dns"] == "unavailable" and findings == []
