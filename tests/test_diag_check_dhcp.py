"""DHCP findings: the foreign lease, the live probe, factory-default routers, one server."""

from __future__ import annotations

import ipaddress

from diag_helpers import (
    DHCP_SERVER,
    FOREIGN_GATEWAY,
    FOREIGN_IP,
    GATEWAY,
    HOST,
    IFACE,
    LOCAL_IP,
    at,
    make_facts,
    nm_new_lease,
    stamp,
)

from router_cli.diagnostics import check_dhcp, dhcp, hostnet
from router_cli.diagnostics.findings import Finding
from router_cli.diagnostics.journal import JournalFacts
from router_cli.diagnostics.probes import PingStats


def run(facts: object) -> tuple[dict[str, str], list[Finding]]:
    statuses, findings = check_dhcp.check_dhcp(facts)  # type: ignore[arg-type]
    return {s.name: s.status for s in statuses}, findings


def ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


def one(findings: list[Finding], id_: str) -> Finding:
    (found,) = [f for f in findings if f.id == id_]
    return found


def home_leases(count: int = 20) -> list[str]:
    lines: list[str] = []
    for n in range(count):
        lines += nm_new_lease(at(16, 1 + n // 3, (n % 3) * 20, 0), LOCAL_IP, acd_pending=False)
    return lines


# ── the lease the journal remembers ──────────────────────────────────────────
def test_a_lease_in_a_foreign_subnet_is_critical_with_the_quoted_lines() -> None:
    lines = home_leases() + nm_new_lease(at(16, 18, 25, 16), FOREIGN_IP)
    lines += nm_new_lease(at(16, 18, 33, 37), FOREIGN_IP)
    states, findings = run(make_facts(*lines))
    assert states["dhcp-journal"] == "ran"
    lease = one(findings, "dhcp.foreign-lease")
    assert lease.severity == "critical" and lease.confidence == "CONFIRMED"
    assert lease.owner_must_act and "198.51.100.0/24" in lease.title
    quoted = [e for e in lease.evidence if "state changed new lease" in e.text]
    assert next(e.at for e in quoted).startswith("2026-12-16T18:25:16")
    assert all(FOREIGN_IP in e.text for e in quoted) and len(quoted) == 2
    assert "usual 192.0.2.0/24" in lease.evidence[0].text
    assert "2 lease(s)" in lease.evidence[0].text


def test_the_factory_subnet_of_a_known_router_family_is_named() -> None:
    lines = home_leases() + nm_new_lease(at(16, 18, 25, 16), "192.168.31.77")
    _, findings = run(make_facts(*lines))
    lease = one(findings, "dhcp.foreign-lease")
    hint = next(e for e in lease.evidence if e.source == "factory-defaults")
    assert "192.168.31.1" in hint.text and "Xiaomi" in hint.text


def test_the_host_being_in_the_foreign_net_right_now_is_stated() -> None:
    lines = home_leases() + nm_new_lease(at(17, 20, 0, 0), FOREIGN_IP)
    facts = make_facts(*lines, network=ipaddress.IPv4Network("198.51.100.0/24"))
    lease = one(run(facts)[1], "dhcp.foreign-lease")
    assert any("right now" in e.text for e in lease.evidence)


def test_a_host_that_moved_between_two_networks_is_not_accused() -> None:
    lines = nm_new_lease(at(16, 1, 0, 0), LOCAL_IP, acd_pending=False)
    lines += nm_new_lease(at(16, 2, 0, 0), FOREIGN_IP, acd_pending=False)
    states, findings = run(make_facts(*lines))
    assert "dhcp.foreign-lease" not in ids(findings)
    assert states["dhcp-journal"] == "ran"


def test_no_journal_no_lease_analysis() -> None:
    facts = make_facts(parse=False)
    facts.journal = JournalFacts(error="journalctl is not installed")
    states, findings = run(facts)
    assert states["dhcp-journal"] == "unavailable" and "dhcp.foreign-lease" not in ids(findings)


def test_two_servers_named_in_the_leases() -> None:
    def line(server: str, address: str, minute: int) -> str:
        return (
            f"{stamp(at(16, 3, minute, 0))} {HOST} systemd-networkd[7]: eth0: DHCPv4 address "
            f"{address}/24, gateway {server} acquired from {server}"
        )

    lines = [line(DHCP_SERVER, LOCAL_IP, m) for m in range(1, 8)] + [
        line(FOREIGN_GATEWAY, FOREIGN_IP, 9)
    ]
    findings = run(make_facts(*lines))[1]
    multi = one(findings, "dhcp.multiple-servers")
    assert multi.severity == "warning" and multi.confidence == "CONFIRMED"
    text = "\n".join(e.text for e in multi.evidence)
    assert f"{DHCP_SERVER}: 7 lease(s)" in text and f"{FOREIGN_GATEWAY}: 1 lease(s)" in text


# ── the live probe ───────────────────────────────────────────────────────────
def offer(
    server: str = DHCP_SERVER,
    ip: str = LOCAL_IP,
    router: str = GATEWAY,
    mask: str = "255.255.255.0",
) -> dhcp.DhcpOffer:
    return dhcp.DhcpOffer(server, server, ip, mask, (router,), (router,), 3600, None)


def test_without_active_probes_nothing_is_sent_and_it_says_so() -> None:
    states, findings = run(make_facts(active=False))
    assert states["dhcp-probe"] == "skipped"
    assert not findings or "dhcp.probe-limited" not in ids(findings)


def test_a_probe_that_could_not_run_is_info_with_the_way_to_enable_it() -> None:
    result = dhcp.ProbeResult(
        "unavailable",
        reason="a DHCP client listens on UDP port 68, and this user may not bind it",
        hint="run it once as root or give the interpreter CAP_NET_BIND_SERVICE",
    )
    states, findings = run(make_facts(active=True, dhcp=result))
    assert states["dhcp-probe"] == "degraded"
    limited = one(findings, "dhcp.probe-limited")
    assert limited.severity == "info" and "CAP_NET_BIND_SERVICE" in limited.next_check
    assert "port 68" in limited.evidence[0].text


def test_a_foreign_offer_is_a_rogue_server() -> None:
    result = dhcp.ProbeResult(
        "ok",
        (offer(), offer(FOREIGN_GATEWAY, FOREIGN_IP, FOREIGN_GATEWAY)),
        sent=2,
    )
    states, findings = run(make_facts(active=True, dhcp=result))
    assert states["dhcp-probe"] == "ran"
    rogue = one(findings, "dhcp.rogue-server")
    assert rogue.severity == "critical" and rogue.confidence == "CONFIRMED"
    assert FOREIGN_GATEWAY in rogue.title and "198.51.100.0/24" in rogue.title
    text = "\n".join(e.text for e in rogue.evidence)
    assert f"DHCPOFFER from {DHCP_SERVER}" in text and f"DHCPOFFER from {FOREIGN_GATEWAY}" in text
    assert "dhcp.multiple-servers" not in ids(findings)  # one finding, the worse one


def test_a_foreign_gateway_in_an_otherwise_normal_offer_is_foreign_too() -> None:
    result = dhcp.ProbeResult("ok", (offer(router=FOREIGN_GATEWAY),), sent=2)
    assert "dhcp.rogue-server" in ids(run(make_facts(active=True, dhcp=result))[1])


def test_two_servers_in_the_lan_subnet_are_a_warning_not_a_rogue() -> None:
    result = dhcp.ProbeResult("ok", (offer(), offer("192.0.2.2", "192.0.2.77")), sent=2)
    findings = run(make_facts(active=True, dhcp=result))[1]
    assert ids(findings) == ["dhcp.multiple-servers"]
    assert findings[0].severity == "warning"


def test_one_ordinary_offer_is_not_a_problem() -> None:
    result = dhcp.ProbeResult("ok", (offer(),), sent=2)
    findings = run(make_facts(active=True, dhcp=result))[1]
    assert "dhcp.rogue-server" not in ids(findings) and "dhcp.multiple-servers" not in ids(findings)


def test_nobody_answering_is_a_warning_only_when_the_host_runs_on_a_lease() -> None:
    silent = dhcp.ProbeResult("ok", (), sent=2)
    lease = hostnet.CurrentLease(LOCAL_IP, None, DHCP_SERVER, 3600, (GATEWAY,), (), None)
    with_lease = one(run(make_facts(active=True, dhcp=silent, lease=lease))[1], "dhcp.no-offer")
    assert with_lease.severity == "warning" and with_lease.confidence == "INFERRED"
    assert one(run(make_facts(active=True, dhcp=silent))[1], "dhcp.no-offer").severity == "info"


def test_active_but_no_probe_result_is_unavailable() -> None:
    states, _ = run(make_facts(active=True, dhcp=None))
    assert states["dhcp-probe"] == "unavailable"


# ── a router in factory mode on this wire ────────────────────────────────────
def neighbour(
    ip: str,
    state: str = "STALE",
    mac: str | None = "02:00:00:00:00:13",
    confirmed: int | None = 120,
) -> hostnet.Neighbour:
    return hostnet.Neighbour(ip, IFACE, mac, state, 1, 5, confirmed, 5)


def test_a_factory_router_answering_arp_outside_the_lan_is_critical() -> None:
    facts = make_facts(neighbours=[neighbour("192.168.31.1")])
    states, findings = run(facts)
    assert states["factory-gateways"] == "ran"
    found = one(findings, "network.factory-gateway")
    assert found.severity == "critical" and found.confidence == "CONFIRMED" and found.owner_must_act
    assert "192.168.31.1" in found.title and GATEWAY in found.title
    assert (
        "Xiaomi" in found.evidence[0].text
        and "02:00:00:00:00:13 (Xiaomi)" in found.evidence[0].text
    )
    assert "confirmed 2 min ago" in found.evidence[0].text


def test_an_icmp_answer_alone_counts_too() -> None:
    ping = PingStats("192.168.2.1", 3, 3, (1.0, 1.4, 1.2))
    facts = make_facts(active=True, factory_pings={"192.168.2.1": ping})
    found = one(run(facts)[1], "network.factory-gateway")
    assert "ICMP 3/3" in found.evidence[0].text


def test_a_silent_address_is_not_reported() -> None:
    facts = make_facts(
        neighbours=[neighbour("192.168.31.1", "FAILED", None, None)],
        active=True,
        factory_pings={"192.168.31.1": PingStats("192.168.31.1", 3, 0, ())},
    )
    assert "network.factory-gateway" not in ids(run(facts)[1])


def test_the_lans_own_gateway_is_never_a_rogue_even_at_a_factory_address() -> None:
    facts = make_facts(
        network=ipaddress.IPv4Network("192.168.1.0/24"),
        gateway="192.168.1.1",
        local_ip="192.168.1.56",
        neighbours=[neighbour("192.168.1.1")],
    )
    assert "network.factory-gateway" not in ids(run(facts)[1])


def test_a_factory_address_inside_our_own_subnet_is_only_a_warning() -> None:
    facts = make_facts(
        network=ipaddress.IPv4Network("192.168.1.0/24"),
        gateway="192.168.1.254",
        local_ip="192.168.1.56",
        neighbours=[neighbour("192.168.1.1")],
    )
    found = one(run(facts)[1], "network.factory-gateway")
    assert found.severity == "warning"


# ── another subnet on this host or this wire ─────────────────────────────────
def test_a_second_nic_in_another_private_subnet_is_flagged_but_docker_is_not() -> None:
    addresses = [
        hostnet.IfaceAddress(IFACE, LOCAL_IP, 24, True, True),
        hostnet.IfaceAddress("eth1", "198.51.100.7", 24, True, True),
        hostnet.IfaceAddress("docker0", "172.17.0.1", 16, False, False),
    ]
    routes = [hostnet.Route("198.51.100.0/24", None, "eth1", 0, "kernel", "198.51.100.7")]
    findings = run(make_facts(addresses=addresses, routes=routes))[1]
    found = one(findings, "network.second-subnet")
    assert found.severity == "warning" and found.confidence == "INFERRED"
    assert "eth1" in found.title and "198.51.100.0/24" in found.title
    assert any("ip route" in e.text for e in found.evidence)


def test_a_secondary_address_on_the_same_nic_in_the_same_subnet_is_normal() -> None:
    addresses = [
        hostnet.IfaceAddress(IFACE, LOCAL_IP, 24, True, True),
        hostnet.IfaceAddress(IFACE, "192.0.2.57", 24, False, True),
    ]
    assert "network.second-subnet" not in ids(run(make_facts(addresses=addresses))[1])


def test_devices_answering_from_another_subnet_on_this_wire() -> None:
    neighbours = [
        neighbour("198.51.100.1", "STALE"),
        neighbour("198.51.100.9", "FAILED", None, None),  # asked, nobody there
        neighbour(GATEWAY, "REACHABLE", "02:00:00:00:00:01"),
        neighbour("169.254.7.7", "STALE"),
        neighbour("8.8.8.8", "STALE"),  # not a private address
    ]
    found = one(run(make_facts(neighbours=neighbours))[1], "network.foreign-neighbours")
    assert found.confidence == "CONFIRMED" and "198.51.100.0/24" in found.title
    assert [e.text.split()[0] for e in found.evidence] == ["198.51.100.1"]


# ── one server ───────────────────────────────────────────────────────────────
LEASE = hostnet.CurrentLease(
    LOCAL_IP, "255.255.255.0", DHCP_SERVER, 3600, (GATEWAY,), (GATEWAY, "1.1.1.1"), 1797544086
)


def test_a_separate_dhcp_server_is_a_single_point_of_failure() -> None:
    facts = make_facts(
        lease=LEASE, neighbours=[neighbour(DHCP_SERVER, "REACHABLE", "02:00:00:00:00:39", None)]
    )
    single = one(run(facts)[1], "dhcp.single-server")
    assert single.severity == "warning" and single.confidence == "CONFIRMED"
    text = "\n".join(e.text for e in single.evidence)
    assert (
        DHCP_SERVER in single.title and "lease time 1 h" in text and "renewed from it every" in text
    )
    assert f"DNS {GATEWAY}, 1.1.1.1" in text and "ip neigh" in text
    assert DHCP_SERVER in single.next_check


def test_the_gateway_doing_dhcp_itself_is_only_info() -> None:
    lease = hostnet.CurrentLease(LOCAL_IP, None, GATEWAY, 86400, (GATEWAY,), (), None)
    assert one(run(make_facts(lease=lease))[1], "dhcp.single-server").severity == "info"


def test_two_servers_or_none_known_is_no_single_point_finding() -> None:
    result = dhcp.ProbeResult("ok", (offer(), offer("192.0.2.2", "192.0.2.77")), sent=2)
    assert "dhcp.single-server" not in ids(
        run(make_facts(lease=LEASE, active=True, dhcp=result))[1]
    )
    assert "dhcp.single-server" not in ids(run(make_facts())[1])


def test_the_servers_the_journal_names_count_for_the_single_point_check() -> None:
    line = (
        f"{stamp(at(16, 3, 1, 0))} {HOST} systemd-networkd[7]: eth0: DHCPv4 address "
        f"{LOCAL_IP}/24, gateway {GATEWAY} acquired from {DHCP_SERVER}"
    )
    assert "dhcp.single-server" in ids(run(make_facts(line))[1])
