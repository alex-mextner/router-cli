"""Inventory expectations against what this host sees: stale data, swapped gateway, dead node."""

from __future__ import annotations

from datetime import datetime, timedelta

from diag_helpers import GATEWAY, GATEWAY_MAC, IFACE, at, make_facts

from router_cli.diagnostics import check_inventory, hostnet
from router_cli.diagnostics.facts import Contributed
from router_cli.diagnostics.findings import CheckStatus, Evidence, Finding
from router_cli.diagnostics.inventory_facts import (
    DeviceFact,
    Holder,
    InventoryFacts,
    MeshNodeFact,
    ServiceFact,
)
from router_cli.diagnostics.probes import PingStats

NOW = at(17, 21, 0)
OLD_GW_MAC = "02:00:00:00:00:aa"
ROOT_MAC, ROOT_IP = "02:00:00:00:00:13", "192.0.2.13"
CHILD_MAC, CHILD_IP = "02:00:00:00:00:20", "192.0.2.20"


def node(mac: str, ip: str, **kwargs: object) -> MeshNodeFact:
    base = {
        "name": "second",
        "location": "Bedroom",
        "model": "Xiaomi Mesh AX3000",
        "rom": "1.0.180",
        "ap_mode": True,
        "root": False,
        "online": True,
        "last_seen": NOW - timedelta(days=71),
    }
    return MeshNodeFact(mac=mac, ip=ip, **{**base, **kwargs})  # type: ignore[arg-type]


def inv(**kwargs: object) -> InventoryFacts:
    base: dict[str, object] = {
        "path": "/data/inventory.sqlite3",
        "last_sweep": NOW - timedelta(minutes=4),
        "last_poll": None,
        "sweeps_in_window": 500,
        "router": {"driver": "ubee_evw32c", "model": "EVW32C", "host": GATEWAY},
        "gateway": None,
        "mesh_nodes": (),
    }
    return InventoryFacts(**{**base, **kwargs})  # type: ignore[arg-type]


def run(
    facts: object, contributed: Contributed | None = None
) -> tuple[dict[str, CheckStatus], list[Finding]]:
    statuses, findings = check_inventory.check_inventory(facts, contributed or Contributed())  # type: ignore[arg-type]
    return {s.name: s for s in statuses}, findings


def ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


def one(findings: list[Finding], id_: str) -> Finding:
    (found,) = [f for f in findings if f.id == id_]
    return found


def neigh(ip: str, mac: str | None, state: str, **kwargs: object) -> hostnet.Neighbour:
    base: dict[str, object] = {"probes": 1, "used_s": 5, "confirmed_s": 100, "updated_s": 5}
    return hostnet.Neighbour(ip, IFACE, mac, state, **{**base, **kwargs})  # type: ignore[arg-type]


# ── how old ──────────────────────────────────────────────────────────────────
def test_a_months_old_inventory_is_a_warning_with_the_fix() -> None:
    facts = make_facts(inventory=inv(last_sweep=NOW - timedelta(days=71)))
    statuses, findings = run(facts)
    stale = one(findings, "inventory.stale")
    assert stale.severity == "warning" and stale.source == "inventory"
    assert "71 d ago" in stale.evidence[0].text and "router discover" in stale.next_check
    assert statuses["inventory"].status == "degraded"


def test_a_day_old_inventory_is_info_and_a_fresh_one_is_quiet() -> None:
    old = run(make_facts(inventory=inv(last_sweep=NOW - timedelta(days=2))))[1]
    assert one(old, "inventory.stale").severity == "info"
    states, findings = run(make_facts(inventory=inv()))
    assert "inventory.stale" not in ids(findings) and states["inventory"].status == "ran"


def test_an_inventory_that_never_swept_is_a_warning() -> None:
    _, findings = run(make_facts(inventory=inv(last_sweep=None)))
    assert one(findings, "inventory.stale").severity == "warning"


def test_no_inventory_is_a_status_not_a_finding() -> None:
    states, findings = run(make_facts(inventory_error="no inventory database at /x"))
    assert (
        states["inventory"].status == "unavailable" and "no inventory" in states["inventory"].detail
    )
    assert findings == []


# ── the gateway got replaced ─────────────────────────────────────────────────
def holders() -> dict[str, tuple[Holder, ...]]:
    return {
        GATEWAY: (
            Holder(
                OLD_GW_MAC, "Ubee Interactive", NOW - timedelta(days=80), NOW - timedelta(days=71)
            ),
        )
    }


def test_a_gateway_that_answers_from_a_new_mac_is_a_swap_with_both_sides_as_evidence() -> None:
    facts = make_facts(
        inventory=inv(holders=holders()),
        neighbours=[neigh(GATEWAY, GATEWAY_MAC, "REACHABLE")],
    )
    states, findings = run(facts)
    swap = one(findings, "gateway.swapped")
    assert (
        swap.severity == "warning" and swap.confidence == "CONFIRMED" and swap.source == "inventory"
    )
    assert "from Ubee Interactive to Huawei" in swap.title
    text = "\n".join(e.text for e in swap.evidence)
    assert f"answers ARP from {GATEWAY_MAC} (Huawei) right now" in text
    assert f"knew {GATEWAY} as {OLD_GW_MAC}" in text and "ubee_evw32c" in text
    assert "router detect" in swap.next_check
    assert states["gateway-identity"].status == "ran"


def test_the_same_gateway_mac_is_not_a_swap() -> None:
    same = {GATEWAY: (Holder(GATEWAY_MAC, "Huawei", NOW - timedelta(days=80), NOW),)}
    facts = make_facts(
        inventory=inv(holders=same), neighbours=[neigh(GATEWAY, GATEWAY_MAC, "REACHABLE")]
    )
    assert "gateway.swapped" not in ids(run(facts)[1])


def test_without_an_arp_entry_the_gateway_cannot_be_compared() -> None:
    states, findings = run(make_facts(inventory=inv(holders=holders())))
    assert states["gateway-identity"].status == "degraded"
    assert "gateway.swapped" not in ids(findings)


def test_a_gateway_with_no_history_is_not_a_swap() -> None:
    facts = make_facts(inventory=inv(), neighbours=[neigh(GATEWAY, GATEWAY_MAC, "REACHABLE")])
    states, findings = run(facts)
    assert (
        "gateway.swapped" not in ids(findings) and "no history" in states["gateway-identity"].detail
    )


def test_contributed_gateway_findings_replace_the_inventory_only_one() -> None:
    contributed = Contributed(
        gateway=[
            Finding(
                "gateway.swapped",
                "warning",
                "from the helper",
                (Evidence("x"),),
                "CONFIRMED",
                "-",
                source="inventory.gateway_history",
            )
        ]
    )
    facts = make_facts(
        inventory=inv(holders=holders()), neighbours=[neigh(GATEWAY, GATEWAY_MAC, "REACHABLE")]
    )
    findings = run(facts, contributed)[1]
    assert [f.source for f in findings if f.id == "gateway.swapped"] == [
        "inventory.gateway_history"
    ]


# ── mesh nodes ───────────────────────────────────────────────────────────────
STALE_MESH = inv(
    last_sweep=NOW - timedelta(days=71),
    mesh_nodes=(
        node(ROOT_MAC, ROOT_IP, name="root", location="Hall", root=True),
        node(CHILD_MAC, CHILD_IP),
    ),
)


def test_a_node_the_kernel_could_not_arp_is_dead_even_in_a_stale_inventory() -> None:
    """The real shape: the inventory (months old) says online; the neighbour table says FAILED."""
    facts = make_facts(
        inventory=STALE_MESH,
        neighbours=[
            neigh(ROOT_IP, None, "FAILED", probes=6, confirmed_s=11535),
            neigh(CHILD_IP, CHILD_MAC, "STALE", confirmed_s=169),
        ],
    )
    states, findings = run(facts)
    dead = one(findings, "mesh.node_unreachable")
    assert dead.severity == "critical" and dead.confidence == "CONFIRMED"
    assert dead.source == "inventory" and dead.owner_must_act
    assert ROOT_IP in dead.title and "'root'" in dead.title and "the mesh root" in dead.title
    arp = next(e for e in dead.evidence if e.source == "ip neigh")
    assert "FAILED after 6 ARP probe(s); last confirmed reachable 3 h 12 min ago" in arp.text
    assert arp.at == (NOW - timedelta(seconds=11535)).isoformat(timespec="seconds")
    assert any("inventory snapshot is 71 d old" in e.text for e in dead.evidence)
    assert states["mesh"].status == "ran" and "source: inventory" in states["mesh"].detail
    assert [f.id for f in findings if f.id.startswith("mesh.")] == ["mesh.node_unreachable"]


def test_an_active_ping_decides_over_the_neighbour_table() -> None:
    facts = make_facts(
        active=True,
        inventory=STALE_MESH,
        pings={
            ROOT_IP: PingStats(ROOT_IP, 10, 0, (), "host unreachable"),
            CHILD_IP: PingStats(CHILD_IP, 10, 10, (0.4,) * 10),
        },
        roles={ROOT_IP: "mesh-node", CHILD_IP: "mesh-node"},
    )
    findings = run(facts)[1]
    dead = one(findings, "mesh.node_unreachable")
    assert dead.confidence == "CONFIRMED"
    assert any("10 echoes, no reply: host unreachable" in e.text for e in dead.evidence)


def test_a_node_that_answers_is_fine_even_with_a_stale_inventory() -> None:
    facts = make_facts(
        inventory=STALE_MESH,
        neighbours=[neigh(ROOT_IP, ROOT_MAC, "REACHABLE"), neigh(CHILD_IP, CHILD_MAC, "STALE")],
    )
    assert not [f for f in run(facts)[1] if f.id.startswith("mesh.")]


def test_an_address_taken_over_by_another_device_means_the_node_is_not_there() -> None:
    facts = make_facts(
        inventory=STALE_MESH,
        neighbours=[
            neigh(ROOT_IP, "02:00:00:00:00:99", "REACHABLE"),
            neigh(CHILD_IP, CHILD_MAC, "STALE"),
        ],
    )
    gone = one(run(facts)[1], "mesh.node_unreachable")
    assert gone.confidence == "INFERRED"  # it may have moved to another address
    text = "\n".join(e.text for e in gone.evidence)
    assert f"not the node's {ROOT_MAC}" in text and "another device holds the address" in text


def test_nothing_observed_and_nothing_fresh_means_no_claim() -> None:
    facts = make_facts(inventory=STALE_MESH)
    assert not [f for f in run(facts)[1] if f.id.startswith("mesh.")]


def test_a_fresh_inventory_that_says_offline_is_only_inferred() -> None:
    fresh = inv(mesh_nodes=(node(ROOT_MAC, ROOT_IP, online=False, root=True),))
    findings = run(make_facts(inventory=fresh))[1]
    dead = one(findings, "mesh.node_unreachable")
    assert dead.confidence == "INFERRED"


def test_a_router_mode_node_is_a_warning_that_explains_the_consequence() -> None:
    nodes = (node(CHILD_MAC, CHILD_IP, ap_mode=False),)
    facts = make_facts(
        inventory=inv(mesh_nodes=nodes),
        neighbours=[neigh(CHILD_IP, CHILD_MAC, "REACHABLE")],
    )
    mode = one(run(facts)[1], "mesh.node_router_mode")
    assert mode.severity == "warning" and mode.confidence == "CONFIRMED" and mode.owner_must_act
    assert "own DHCP server" in "\n".join(e.text for e in mode.evidence)
    assert "access-point" in mode.next_check
    stale_mode = one(
        run(make_facts(inventory=inv(mesh_nodes=nodes, last_sweep=NOW - timedelta(days=3))))[1],
        "mesh.node_router_mode",
    )
    assert stale_mode.confidence == "INFERRED"


def test_contributed_mesh_findings_replace_the_inventory_only_ones() -> None:
    helper = Finding(
        "mesh.node_unreachable",
        "critical",
        "from the helper",
        (Evidence("x"),),
        "CONFIRMED",
        "-",
        source="miwifi.mesh_health",
    )
    facts = make_facts(inventory=STALE_MESH, neighbours=[neigh(ROOT_IP, None, "FAILED", probes=6)])
    states, findings = run(facts, Contributed(mesh=[helper]))
    assert [f.source for f in findings if f.id.startswith("mesh.")] == ["miwifi.mesh_health"]
    assert states["mesh"].detail == "from the mesh health report"


def test_no_nodes_known_is_not_a_problem() -> None:
    states, findings = run(make_facts(inventory=inv()))
    assert "no Xiaomi mesh nodes" in states["mesh"].detail and findings == []


# ── devices that are always there, services that should answer ───────────────
def device(name: str, ip: str, online: bool) -> DeviceFact:
    return DeviceFact(
        mac=f"02:00:00:00:00:{ip.split('.')[-1]}",
        ip=ip,
        name=name,
        vendor=None,
        online=online,
        last_seen=NOW - timedelta(hours=5) if not online else NOW,
        presence=0.97,
    )


def test_always_on_devices_that_vanished_are_listed_when_the_inventory_is_fresh() -> None:
    always = (device("printer", "192.0.2.50", False), device("nas", "192.0.2.51", True))
    findings = run(make_facts(inventory=inv(always_on=always)))[1]
    found = one(findings, "device.expected-offline")
    assert found.severity == "info" and found.confidence == "CONFIRMED"
    assert "printer" in found.evidence[0].text and "97 %" in found.evidence[0].text
    three = tuple(device(f"d{n}", f"192.0.2.{60 + n}", False) for n in range(3))
    assert (
        one(run(make_facts(inventory=inv(always_on=three)))[1], "device.expected-offline").severity
        == "warning"
    )


def test_a_stale_inventory_makes_no_claim_about_who_is_offline() -> None:
    always = (device("printer", "192.0.2.50", False),)
    facts = make_facts(inventory=inv(always_on=always, last_sweep=NOW - timedelta(days=2)))
    assert "device.expected-offline" not in ids(run(facts)[1])


def test_the_gateway_and_the_nodes_are_not_double_reported_as_missing_devices() -> None:
    gateway = device("gw", "192.0.2.1", False)
    gateway = DeviceFact(GATEWAY_MAC, "192.0.2.1", "gw", None, False, NOW, 0.99)
    nodes = (node(ROOT_MAC, ROOT_IP, online=False),)
    always = (gateway, DeviceFact(ROOT_MAC, ROOT_IP, "root", None, False, NOW, 0.99))
    facts = make_facts(inventory=inv(always_on=always, gateway=gateway, mesh_nodes=nodes))
    assert "device.expected-offline" not in ids(run(facts)[1])


def test_a_service_failing_its_health_check_on_an_online_device() -> None:
    down = ServiceFact(
        "02:00:00:00:00:50",
        "192.0.2.50",
        "ha-host",
        8123,
        "http",
        "Home",
        "connection refused",
        None,
        NOW - timedelta(minutes=12),
    )
    findings = run(make_facts(inventory=inv(down_services=(down,))))[1]
    found = one(findings, "service.down")
    assert found.severity == "warning" and found.confidence == "CONFIRMED"
    assert (
        "http://192.0.2.50:8123/ (Home): connection refused, checked 12 min ago"
        in found.evidence[0].text
    )
    old = ServiceFact(
        "02:00:00:00:00:50", "192.0.2.50", None, 80, None, None, None, 503, NOW - timedelta(days=3)
    )
    findings = run(make_facts(inventory=inv(down_services=(old,))))[1]
    assert one(findings, "service.down").confidence == "INFERRED"
    assert "HTTP 503" in one(findings, "service.down").evidence[0].text


def test_timestamps_in_evidence_are_iso_with_offsets() -> None:
    facts = make_facts(
        inventory=STALE_MESH, neighbours=[neigh(ROOT_IP, None, "FAILED", probes=6, confirmed_s=60)]
    )
    for finding in run(facts)[1]:
        for item in finding.evidence:
            if item.at:
                assert datetime.fromisoformat(item.at).tzinfo is not None
