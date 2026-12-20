"""``router mesh`` and ``mesh_health``: Xiaomi mesh node health from public answers.

Fixtures under tests/fixtures/miwifi/mesh are SYNTHETIC. ``child_ap`` has the shape of a real
answer (a wired satellite on firmware 1.0.180, read with two public GETs and sanitized);
``root_ap`` and ``router_mode`` are that shape with the fields their scenario is about
changed (a root's ``mesh_nodes`` key and topology; ``wifi_ap`` 0): no router-mode node was
ever captured. Nothing here opens a socket: transports and the ARP table are fakes, and every
test points the config and the database at a temporary directory.
"""

from __future__ import annotations

import copy
import http.client
import json
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from fakelan import FakeLan

from router_cli import cli, credentials
from router_cli._errors import NetworkError, RouterError, UsageError
from router_cli.drivers.miwifi import INIT_INFO, TOPO_GRAPH, mesh_health, parse_topology
from router_cli.durations import human_duration
from router_cli.http import HttpRequest, HttpTransport, check_path
from router_cli.inventory import Inventory, Sighting, from_epoch, to_epoch
from router_cli.lan import world
from router_cli.lan.sweep import Neighbor
from router_cli.mesh.admin import parse_admin, parse_netmode
from router_cli.mesh.known import known_mesh_nodes
from router_cli.mesh.model import (
    FACTORY_GATEWAY,
    FACTORY_SUBNET,
    KnownNode,
    KnownNodes,
    MeshFinding,
    MeshNode,
    MeshReport,
    derive_mode,
    derive_role,
    parse_init_info,
)

MESH = Path(__file__).parent / "fixtures" / "miwifi" / "mesh"
SATELLITE = Path(__file__).parent / "fixtures" / "miwifi" / "satellite"
OCT = "2026-10-07T19:21:13+00:00"
NOW = to_epoch("2026-12-17T20:00:00+00:00")
GATEWAY = "10.9.8.1"
ROOT_MAC, ROOT_IP = "02:00:00:00:00:a0", "10.9.8.2"
CHILD_MAC, CHILD_IP = "02:00:00:00:00:a1", "10.9.8.3"
THIRD_MAC, THIRD_IP = "02:00:00:00:00:a2", "10.9.8.4"
XIAOMI_OUI = "Xiaomi Mobile Software"


def fx(scenario: str, name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((MESH / scenario / f"{name}.json").read_text())
    return data


@pytest.fixture(autouse=True)
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Never read the owner's real inventory, credentials or routing table."""
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))
    monkeypatch.setattr(Inventory, "local_ifaces", lambda self: [])
    monkeypatch.setattr("router_cli.config.default_gateway", lambda: GATEWAY)
    return tmp_path


# ── fakes ────────────────────────────────────────────────────────────────────
class NodeFake:
    """One mesh node as a Transport: the public init_info / topo_graph, an optional admin
    login with ``misystem/status``, or an error for every request (a dead node)."""

    def __init__(
        self,
        host: str,
        init: Any = None,
        topo: Any = None,
        *,
        error: Exception | None = None,
        status: dict[str, Any] | None = None,
        admin: dict[str, Any] | None = None,
    ) -> None:
        self.base_url = f"http://{host}"
        self.init = init
        self.topo = topo
        self.error = error
        self.status = status
        self.admin = admin or {}  # admin API path -> answer; absent = the firmware lacks it
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []

    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        if self.error is not None:
            raise self.error
        if path == INIT_INFO:
            return self._dump(self.init)
        if path == TOPO_GRAPH:
            return self._dump(self.topo)
        if ";stok=0123abcd/api/" in path:
            api = path.split("/api/", 1)[1]
            return self._dump(self.status if api == "misystem/status" else self.admin.get(api))
        raise AssertionError(f"mesh health asked for {path}")

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        if request.kind == "logout":
            return ""
        assert request.kind == "login", request
        ok = dict(request.fields).get("username") == "admin" and self.status is not None
        return json.dumps({"code": 0, "token": "0123abcd"} if ok else {"code": 401})

    @staticmethod
    def _dump(value: Any) -> str:
        if isinstance(value, str):
            return value
        if value is None:
            raise RouterError(what="answered HTTP 404", why="Not Found", how="")
        return json.dumps(value)


class Fleet:
    """host -> NodeFake. An unexpected host is a test failure, not a silent miss."""

    def __init__(self, nodes: Mapping[str, NodeFake] | None = None) -> None:
        self.nodes = dict(nodes or {})
        self.asked: list[str] = []

    def factory(self, host: str, timeout: float) -> NodeFake:
        key = host.split("://", 1)[-1]
        self.asked.append(key)
        assert key in self.nodes, f"unexpected probe of {key}"
        return self.nodes[key]


def dead(host: str, why: str = "[Errno 113] No route to host") -> NodeFake:
    return NodeFake(
        host, error=NetworkError(what=f"could not reach http://{host}", why=why, how="")
    )


def child_node(host: str = CHILD_IP, **kw: Any) -> NodeFake:
    init, topo = fx("child_ap", "xqsystem_init_info"), fx("child_ap", "misystem_topo_graph")
    return NodeFake(host, init, topo, **kw)


def root_node(host: str = ROOT_IP, **kw: Any) -> NodeFake:
    init, topo = fx("root_ap", "xqsystem_init_info"), fx("root_ap", "misystem_topo_graph")
    return NodeFake(host, init, topo, **kw)


def router_node(host: str = THIRD_IP, **kw: Any) -> NodeFake:
    init, topo = fx("router_mode", "xqsystem_init_info"), fx("router_mode", "misystem_topo_graph")
    return NodeFake(host, init, topo, **kw)


def arp(table: Mapping[str, tuple[str | None, str]]) -> Callable[[], Mapping[str, Neighbor]]:
    entries = {ip: Neighbor(ip=ip, mac=mac, state=state) for ip, (mac, state) in table.items()}
    return lambda: entries


def run(
    fleet: Fleet,
    known: KnownNodes | None = None,
    neighbors: Mapping[str, tuple[str | None, str]] | None = None,
    **kw: Any,
) -> MeshReport:
    return mesh_health(
        known=known if known is not None else KnownNodes(),
        transport=fleet.factory,
        neighbors=arp(neighbors or {}),
        now=NOW,
        **kw,
    )


def codes(report: MeshReport) -> list[str]:
    return [f.code for f in report.findings]


def finding(report: MeshReport, code: str) -> MeshFinding:
    (found,) = [f for f in report.findings if f.code == code]
    return found


def row(report: MeshReport, ip: str) -> MeshNode:
    (found,) = [n for n in report.nodes if n.ip == ip]
    return found


def only_node(report: MeshReport) -> MeshNode:
    (node,) = report.nodes
    return node


def evidence(f: MeshFinding) -> str:
    return "\n".join(f.evidence)


# ── inventory seeding ────────────────────────────────────────────────────────
ROOT_FACTS = {
    "miwifi_info": {
        "display_name": "Xiaomi Mesh System AX3000 NE",
        "hardware": "RD28",
        "mesh_root": 1,
        "model": "xiaomi.router.rd28",
        "romversion": "1.0.148",
        "routername": "root_0001",
        "wifi_ap": "1",
    },
    "miwifi_topo": {
        "clients": 15,
        "hardware": "RD28",
        "ip": ROOT_IP,
        "locale": "Study",
        "mode": 2,
        "name": "root_0001",
        "root": True,
    },
}
CHILD_FACTS = {
    "miwifi_info": {
        "display_name": "Xiaomi Mesh System AX3000 NE",
        "hardware": "RD28",
        "mesh_root": 0,
        "model": "xiaomi.router.rd28",
        "romversion": "1.0.148",
        "routername": "child_0002",
        "wifi_ap": "1",
    },
    "miwifi_topo": {
        "clients": 9,
        "hardware": "RD28",
        "ip": CHILD_IP,
        "link_type": "wired",
        "locale": "Study",
        "mode": 3,
        "name": "child_0002",
        "root": False,
    },
}


def seed(
    inv: Inventory,
    mac: str,
    ip: str | None,
    *,
    facts: dict[str, Any] | None = None,
    at: str = OCT,
    reserved: str | None = None,
    vendor: str | None = XIAOMI_OUI,
    names: list[str] | None = None,
) -> None:
    """One device as an earlier ``router discover`` left it (synthetic MACs have no OUI)."""
    sighting = Sighting(mac=mac, ip=ip, facts=facts or {}, names=[(n, "mdns") for n in names or []])
    inv.record_discovery([sighting], at=at)
    with inv.db:
        inv.db.execute(
            "UPDATE devices SET vendor = ?, reserved_ip = ? WHERE mac = ?", (vendor, reserved, mac)
        )


@pytest.fixture
def inventory(sandbox: Path) -> Inventory:
    return Inventory(sandbox / "inv.sqlite3")


@pytest.fixture
def mesh_inventory(inventory: Inventory) -> Inventory:
    """October's picture of the incident network: a root and a wired satellite."""
    seed(inventory, ROOT_MAC, ROOT_IP, facts=ROOT_FACTS, reserved=ROOT_IP)
    seed(inventory, CHILD_MAC, CHILD_IP, facts=CHILD_FACTS)
    return inventory


def known_of(inv: Inventory) -> KnownNodes:
    return known_mesh_nodes(inventory=inv, credential_hosts=False, now=NOW)


# ── parsers ──────────────────────────────────────────────────────────────────
def test_init_info_of_a_real_answer() -> None:
    info = parse_init_info(fx("child_ap", "xqsystem_init_info"))
    assert info is not None
    assert (info.model, info.hardware, info.rom) == ("xiaomi.router.rd28", "RD28", "1.0.180")
    assert (info.name, info.region, info.country) == ("second_0002", "EU", "DE")
    assert info.display_name == "Xiaomi Mesh System AX3000 NE"
    assert (info.initialized, info.ap_mode, info.child_router) == (True, True, False)
    assert info.mesh_key is False and info.mesh_nodes is None
    assert info.internet is False


def test_init_info_of_a_root_has_the_mesh_nodes_key() -> None:
    info = parse_init_info(fx("root_ap", "xqsystem_init_info"))
    assert info is not None and info.mesh_key is True and info.mesh_nodes == 0


@pytest.mark.parametrize("data", [None, [], "x", {}, {"model": ""}, {"model": "openwrt"}])
def test_init_info_that_is_not_a_xiaomi_router(data: Any) -> None:
    assert parse_init_info(data) is None


def test_init_info_tolerates_missing_extra_and_odd_fields() -> None:
    sparse = parse_init_info({"model": "xiaomi.router.rd28"})
    assert sparse is not None
    assert sparse.rom is None and sparse.name is None and sparse.region is None
    assert sparse.initialized is None and sparse.ap_mode is None and sparse.child_router is None
    odd = parse_init_info(
        {
            "model": "xiaomi.router.rd28",
            "wifi_ap": "1",
            "inited": "0",
            "child_router": True,
            "romversion": 7,
            "routername": "  ",
            "mesh_nodes": {"a": 1},
            "brand_new_field": {"x": [1, 2]},
        }
    )
    assert odd is not None
    assert (odd.ap_mode, odd.initialized, odd.child_router) == (True, False, True)
    assert odd.rom == "7" and odd.name is None and odd.mesh_key is True and odd.mesh_nodes == 1
    garbage = parse_init_info({"model": "xiaomi.router.rd28", "wifi_ap": "maybe", "inited": []})
    assert garbage is not None and garbage.ap_mode is None and garbage.initialized is None


def test_topology_of_a_satellite_and_a_root() -> None:
    child = parse_topology(fx("child_ap", "misystem_topo_graph"))
    assert child is not None
    assert (child.ip, child.name, child.placement, child.mode) == (
        CHILD_IP,
        "second_0002",
        "default",
        3,
    )
    assert child.leafs == [] and child.clients is None
    root = parse_topology(fx("root_ap", "misystem_topo_graph"))
    assert root is not None and root.mode == 2 and root.clients == 16
    (leaf,) = root.leafs
    assert (leaf["ip"], leaf["name"], leaf["link_type"]) == (CHILD_IP, "second_0002", "wired")


@pytest.mark.parametrize("data", [None, {}, {"graph": []}, {"graph": {}}, {"graph": "x"}])
def test_topology_without_a_graph_is_absent(data: Any) -> None:
    assert parse_topology(data) is None


def test_topology_with_a_bare_graph_and_odd_leafs() -> None:
    bare = parse_topology({"graph": {"mode": 3, "leafs": "oops"}})
    assert bare is not None and bare.ip is None and bare.leafs == []
    mixed = parse_topology({"graph": {"ip": CHILD_IP, "leafs": [None, 5, {"ip": THIRD_IP}]}})
    assert mixed is not None and [leaf["ip"] for leaf in mixed.leafs] == [THIRD_IP]


@pytest.mark.parametrize(
    ("wifi_ap", "topo_ip", "want", "confidence"),
    [
        (1, CHILD_IP, "ap", "CONFIRMED"),
        ("1", None, "ap", "CONFIRMED"),
        (0, CHILD_IP, "router", "INFERRED"),  # the complement of the documented flag
        (0, FACTORY_GATEWAY, "router", "CONFIRMED"),  # two independent signals
        (None, FACTORY_GATEWAY, "router", "INFERRED"),
        (None, None, "unknown", "INFERRED"),
        (1, FACTORY_GATEWAY, "unknown", "INFERRED"),  # the signals disagree
    ],
)
def test_mode_decision(wifi_ap: Any, topo_ip: str | None, want: str, confidence: str) -> None:
    data: dict[str, Any] = {"model": "xiaomi.router.rd28"}
    if wifi_ap is not None:
        data["wifi_ap"] = wifi_ap
    topo = parse_topology({"graph": {"ip": topo_ip}}) if topo_ip else None
    verdict = derive_mode(parse_init_info(data), topo)
    assert (verdict.value, verdict.confidence) == (want, confidence)
    assert verdict.evidence  # every verdict says what it rests on


@pytest.mark.parametrize(
    ("topo_mode", "leafs", "mesh_key", "child_router", "want", "confidence"),
    [
        (2, 1, True, False, "root", "CONFIRMED"),
        (3, 0, False, True, "child", "CONFIRMED"),
        (3, 0, False, False, "child", "INFERRED"),  # topology says satellite, init_info disagrees
        (3, 0, False, None, "child", "CONFIRMED"),
        (None, 0, True, None, "root", "INFERRED"),
        (None, 2, False, None, "root", "INFERRED"),
        (None, 0, False, True, "child", "INFERRED"),
        (2, 0, False, True, "unknown", "INFERRED"),  # root by topology, child by init_info
        (0, 0, False, None, "unknown", "INFERRED"),
        (None, 0, False, None, "unknown", "INFERRED"),
    ],
)
def test_role_decision(
    topo_mode: int | None,
    leafs: int,
    mesh_key: bool,
    child_router: bool | None,
    want: str,
    confidence: str,
) -> None:
    data: dict[str, Any] = {"model": "xiaomi.router.rd28"}
    if mesh_key:
        data["mesh_nodes"] = []
    if child_router is not None:
        data["child_router"] = "1" if child_router else "0"
    graph: dict[str, Any] = {"ip": CHILD_IP}
    if topo_mode is not None:
        graph["mode"] = topo_mode
    if leafs:
        graph["leafs"] = [{"ip": f"10.9.8.{20 + i}"} for i in range(leafs)]
    verdict = derive_role(parse_init_info(data), parse_topology({"graph": graph}))
    assert (verdict.value, verdict.confidence) == (want, confidence)
    assert verdict.evidence


# ── the incident: the root is dead, the satellite answers under a new name ───
def incident(inv: Inventory, **kw: Any) -> MeshReport:
    fleet = Fleet({ROOT_IP: dead(ROOT_IP), CHILD_IP: child_node()})
    table = {ROOT_IP: (None, "FAILED"), CHILD_IP: (CHILD_MAC, "REACHABLE")}
    return run(fleet, known_of(inv), table, **kw)


def test_incident_rows(mesh_inventory: Inventory) -> None:
    root, child = incident(mesh_inventory).nodes  # roots first
    # the satellite answers: identity, mode and ROM are the live ones
    assert (child.ip, child.mac, child.state, child.reachable) == (
        CHILD_IP,
        CHILD_MAC,
        "online",
        True,
    )
    assert (child.model, child.hardware, child.rom) == ("xiaomi.router.rd28", "RD28", "1.0.180")
    assert (child.region, child.country, child.name, child.placement) == (
        "EU",
        "DE",
        "second_0002",
        "default",
    )
    assert (child.mode, child.mode_confidence) == ("ap", "CONFIRMED")
    assert (child.role, child.role_confidence, child.topo_mode) == ("child", "INFERRED", 3)
    assert child.initialized is True and child.identity_from == "live"
    assert (child.last_seen, child.last_seen_source) == (from_epoch(NOW), "probe")
    assert child.uptime_s is None and child.booted_at is None  # not public
    # the dead root is a first-class row: identity and last sighting come from the inventory
    assert (root.ip, root.mac, root.state, root.reachable) == (
        ROOT_IP,
        ROOT_MAC,
        "unreachable",
        False,
    )
    assert (root.name, root.rom, root.hardware, root.clients) == (
        "root_0001",
        "1.0.148",
        "RD28",
        15,
    )
    assert (root.role, root.role_confidence) == ("root", "INFERRED")
    assert (root.identity_from, root.basis, root.in_inventory) == ("inventory", "inventory", True)
    assert (root.last_seen, root.last_seen_source) == (OCT, "inventory")
    assert root.last_seen_age_s == NOW - to_epoch(OCT)
    assert root.error and "No route to host" in root.error


def test_incident_findings_are_ranked_and_evidenced(mesh_inventory: Inventory) -> None:
    report = incident(mesh_inventory)
    assert codes(report) == [
        "node_unreachable",
        "child_without_root",
        "node_renamed",
        "rom_changed",
    ]
    assert [f.severity for f in report.findings] == ["critical", "warning", "warning", "info"]
    down = finding(report, "node_unreachable")
    assert down.confidence == "CONFIRMED" and ROOT_IP in down.title and "root" in down.title
    text = evidence(down)
    assert "No route to host" in text  # why the probe failed
    assert "FAILED" in text  # the kernel could not even resolve its MAC
    assert OCT in text and "reserved" in text.lower()  # last seen, and its DHCP reservation
    assert "15" in text  # clients on it at the last topology snapshot
    assert "ping" in down.next_check and ROOT_IP in down.next_check
    orphan = finding(report, "child_without_root")
    assert orphan.confidence == "INFERRED" and CHILD_IP in orphan.title
    assert ROOT_IP in evidence(orphan) and "unreachable" in evidence(orphan)
    assert evidence(orphan).count("child_router=0") == 1  # said once, and only role signals
    assert "wifi_ap" not in evidence(orphan)
    renamed = finding(report, "node_renamed")
    assert renamed.confidence == "CONFIRMED"
    assert "child_0002" in evidence(renamed) and "second_0002" in evidence(renamed)
    assert "Study" in evidence(renamed) and "default" in evidence(renamed)
    assert "reset" in renamed.next_check  # a placement back at "default" is what a reset does
    assert "1.0.148" in finding(report, "rom_changed").title
    for f in report.findings:
        assert f.confidence in {"CONFIRMED", "INFERRED"}
        assert f.evidence and f.next_check and f.title


def test_a_stale_inventory_says_so(mesh_inventory: Inventory) -> None:
    report = incident(mesh_inventory)
    assert "has not been refreshed" in evidence(finding(report, "node_unreachable"))
    assert report.inventory_last_discover == OCT


def test_a_node_that_answers_arp_but_not_http(mesh_inventory: Inventory) -> None:
    fleet = Fleet(
        {ROOT_IP: dead(ROOT_IP, "[Errno 111] Connection refused"), CHILD_IP: child_node()}
    )
    table = {ROOT_IP: (ROOT_MAC, "STALE"), CHILD_IP: (CHILD_MAC, "REACHABLE")}
    report = run(fleet, known_of(mesh_inventory), table)
    down = finding(report, "node_unreachable")
    assert "ARP" in down.title and ROOT_MAC in evidence(down)
    assert "Connection refused" in evidence(down) and "web" in down.next_check.lower()


def test_a_node_without_an_address_is_still_a_row(inventory: Inventory) -> None:
    seed(inventory, ROOT_MAC, None, facts=ROOT_FACTS, reserved=None)
    with inventory.db:  # the sighting had no address and the topology fact has one
        inventory.db.execute("UPDATE discovery SET value = '{}' WHERE source = 'miwifi_topo'")
    report = run(Fleet(), known_of(inventory))
    node = only_node(report)
    assert node.ip is None and node.state == "unreachable"
    assert node.error and "no address" in node.error
    assert "no address" in evidence(finding(report, "node_unreachable"))


def test_a_node_that_moved_points_at_its_new_address(mesh_inventory: Inventory) -> None:
    fleet = Fleet({ROOT_IP: dead(ROOT_IP), CHILD_IP: child_node()})
    table = {
        ROOT_IP: (None, "FAILED"),
        CHILD_IP: (CHILD_MAC, "REACHABLE"),
        "10.9.8.99": (ROOT_MAC, "REACHABLE"),  # the root's MAC, at an address nobody asked about
    }
    report = run(fleet, known_of(mesh_inventory), table)
    down = finding(report, "node_unreachable")
    assert down.title.endswith(f"is unreachable at {ROOT_IP}")
    assert "10.9.8.99" in evidence(down) and "10.9.8.99" in down.next_check


def test_a_known_node_on_the_factory_subnet_says_why_it_is_out_of_reach() -> None:
    known = KnownNodes(nodes=[KnownNode(ip=FACTORY_GATEWAY, mac=ROOT_MAC, name="root_0001")])
    report = run(Fleet({FACTORY_GATEWAY: dead(FACTORY_GATEWAY)}), known)
    assert "factory subnet" in evidence(finding(report, "node_unreachable"))


# ── modes, roles, topology ───────────────────────────────────────────────────
def test_node_in_router_mode_on_the_factory_subnet() -> None:
    node = router_node(THIRD_IP)
    node.topo = copy.deepcopy(node.topo)
    node.topo["graph"]["ip"] = FACTORY_GATEWAY  # its own LAN is Xiaomi's factory default
    report = run(Fleet({THIRD_IP: node}), hosts=[THIRD_IP])
    assert (only_node(report).mode, only_node(report).mode_confidence) == ("router", "CONFIRMED")
    f = finding(report, "node_router_mode")
    assert f.severity == "critical" and f.confidence == "CONFIRMED"
    assert FACTORY_GATEWAY in evidence(f) and "wifi_ap" in evidence(f)
    assert "DHCP" in f.title and "DHCP" in evidence(f)
    assert "access-point" in f.next_check and THIRD_IP in f.next_check
    assert "connect=0" not in evidence(f)  # the fixture reports internet


def test_router_mode_from_the_flag_alone_is_inferred() -> None:
    node = router_node()
    node.init = {**node.init, "connect": 0}
    report = run(Fleet({THIRD_IP: node}), hosts=[THIRD_IP])
    f = finding(report, "node_router_mode")
    assert (f.severity, f.confidence) == ("critical", "INFERRED")
    assert "connect=0" in evidence(f) and "no route out" in evidence(f)


def test_the_networks_own_router_is_not_an_alarm() -> None:
    node = router_node(GATEWAY)
    report = run(Fleet({GATEWAY: node}), hosts=[GATEWAY])
    f = finding(report, "node_router_mode")
    assert f.severity == "info" and "this network's router" in f.title
    # ...unless it says it has no internet: that is the symptom of the incident
    node.init = {**node.init, "connect": 0}
    again = finding(run(Fleet({GATEWAY: node}), hosts=[GATEWAY]), "node_router_mode")
    assert again.severity == "critical"


def test_factory_fresh_node_is_flagged() -> None:
    node = child_node(THIRD_IP)
    node.init = {**node.init, "inited": 0}
    report = run(Fleet({THIRD_IP: node}), hosts=[THIRD_IP])
    f = finding(report, "node_factory_defaults")
    assert f.severity == "warning" and "inited=0" in evidence(f)
    assert only_node(report).initialized is False
    assert "node_router_mode" not in codes(report)  # the flag says it is bridged


def test_factory_fresh_router_mode_node_is_one_finding() -> None:
    node = router_node()
    node.init = {**node.init, "inited": 0}
    report = run(Fleet({THIRD_IP: node}), hosts=[THIRD_IP])
    assert "node_factory_defaults" not in codes(report)
    assert "inited=0" in evidence(finding(report, "node_router_mode"))


def test_ap_mode_nodes_raise_no_router_mode_finding() -> None:
    report = run(Fleet({CHILD_IP: child_node()}), hosts=[CHILD_IP])
    assert "node_router_mode" not in codes(report)


def test_two_roots() -> None:
    first, second = root_node(ROOT_IP), root_node(THIRD_IP)
    for node in (first, second):  # no satellites to chase: the roots are the point
        node.topo = copy.deepcopy(node.topo)
        node.topo["graph"].pop("leafs")
    report = run(Fleet({ROOT_IP: first, THIRD_IP: second}), hosts=[ROOT_IP, THIRD_IP])
    f = finding(report, "two_roots")
    assert f.severity == "warning" and f.confidence == "CONFIRMED"
    assert ROOT_IP in evidence(f) and THIRD_IP in evidence(f) and "synth" in evidence(f)
    assert "child_without_root" not in codes(report)


def test_a_root_and_its_listed_satellite_are_healthy() -> None:
    child = child_node()
    child.init = {**child.init, "child_router": "1"}
    report = run(Fleet({ROOT_IP: root_node(), CHILD_IP: child}), hosts=[ROOT_IP, CHILD_IP])
    assert [n.role for n in report.nodes] == ["root", "child"]
    assert [n.role_confidence for n in report.nodes] == ["CONFIRMED", "CONFIRMED"]
    assert report.findings == []


def test_satellites_are_found_through_the_root_topology() -> None:
    fleet = Fleet({ROOT_IP: root_node(), CHILD_IP: child_node()})
    report = run(fleet, hosts=[ROOT_IP])  # only the root was named
    child = row(report, CHILD_IP)
    assert child.basis == "topology" and child.reachable and child.role == "child"
    assert fleet.asked.count(ROOT_IP) == 1  # one probe per node


def test_a_listed_satellite_that_is_dead_carries_the_roots_word_for_it() -> None:
    report = run(Fleet({ROOT_IP: root_node(), CHILD_IP: dead(CHILD_IP)}), hosts=[ROOT_IP])
    down = finding(report, "node_unreachable")
    assert CHILD_IP in down.title
    assert "lists" in evidence(down) and "wired" in evidence(down)


def test_topology_probes_are_bounded_and_stay_on_the_lan() -> None:
    root = root_node()
    root.topo = copy.deepcopy(root.topo)
    leafs = [{"ip": "8.8.8.8", "name": "public"}]  # a topology must not aim the probes outward
    leafs += [{"ip": f"10.9.9.{i}", "name": f"n{i}"} for i in range(1, 21)]
    root.topo["graph"]["leafs"] = leafs
    fleet = Fleet({ROOT_IP: root, **{f"10.9.9.{i}": dead(f"10.9.9.{i}") for i in range(1, 21)}})
    report = run(fleet, hosts=[ROOT_IP])
    assert len(fleet.asked) == 1 + 8  # the root, then at most eight of the satellites it lists
    assert "8.8.8.8" not in fleet.asked and len(report.nodes) == 9


def test_a_child_the_root_does_not_list_is_flagged() -> None:
    root = root_node()
    root.topo = copy.deepcopy(root.topo)
    root.topo["graph"]["leafs"][0].update(ip="10.9.8.77", name="elsewhere_0009")
    fleet = Fleet({ROOT_IP: root, CHILD_IP: child_node(), "10.9.8.77": dead("10.9.8.77")})
    report = run(fleet, hosts=[ROOT_IP, CHILD_IP])
    f = finding(report, "child_not_in_root_topology")
    assert f.confidence == "INFERRED" and CHILD_IP in f.title and ROOT_IP in f.title
    assert "10.9.8.77" in evidence(f)


def test_rom_mismatch_between_reachable_nodes() -> None:
    root = root_node()
    root.init = {**root.init, "romversion": "1.0.148"}
    report = run(Fleet({ROOT_IP: root, CHILD_IP: child_node()}), hosts=[ROOT_IP, CHILD_IP])
    f = finding(report, "rom_mismatch")
    assert f.severity == "info" and "1.0.148" in evidence(f) and "1.0.180" in evidence(f)


# ── identity changes ─────────────────────────────────────────────────────────
def test_only_the_name_changed_is_informational(mesh_inventory: Inventory) -> None:
    child = child_node()
    child.init = {**child.init, "routername": "child_0002", "romversion": "1.0.148"}
    child.topo = copy.deepcopy(child.topo)
    child.topo["graph"].update(locale="Study", name="child_0002")
    known = known_of(mesh_inventory)
    known.nodes = [n for n in known.nodes if n.ip == CHILD_IP]
    assert codes(run(Fleet({CHILD_IP: child}), known)) == ["child_without_root"]
    child.init = {**child.init, "routername": "bedroom_node"}
    renamed = finding(run(Fleet({CHILD_IP: child}), known), "node_renamed")
    assert renamed.severity == "info" and "child_0002" in evidence(renamed)
    assert "reset" not in renamed.next_check


def test_a_role_flip_since_the_inventory(mesh_inventory: Inventory) -> None:
    """The inventory had a satellite; the node now answers as a root of its own."""
    fleet = Fleet({ROOT_IP: dead(ROOT_IP), CHILD_IP: root_node(CHILD_IP)})
    report = run(fleet, known_of(mesh_inventory), {CHILD_IP: (CHILD_MAC, "STALE")})
    flip = finding(report, "node_role_changed")
    assert flip.severity == "warning" and flip.confidence == "CONFIRMED"
    assert "child" in flip.title and "root" in flip.title


def test_a_second_mac_of_the_same_box_is_the_same_node(mesh_inventory: Inventory) -> None:
    radio = "02:00:00:00:00:a5"  # the satellite's own radio, not its LAN MAC
    fleet = Fleet({ROOT_IP: dead(ROOT_IP), CHILD_IP: child_node()})
    report = run(fleet, known_of(mesh_inventory), {CHILD_IP: (radio, "REACHABLE")})
    assert row(report, CHILD_IP).in_inventory is True
    assert [n.ip for n in report.nodes].count(CHILD_IP) == 1  # no phantom "gone" row


# ── the factory subnet in the inventory ──────────────────────────────────────
def test_devices_on_the_factory_subnet(inventory: Inventory) -> None:
    seed(inventory, "02:00:00:00:00:b1", FACTORY_GATEWAY, vendor=XIAOMI_OUI)
    seed(
        inventory,
        "02:00:00:00:00:b2",
        "192.168.31.123",
        vendor="Acme",
        at="2026-10-07T19:30:00+00:00",
    )
    seed(inventory, "02:00:00:00:00:b3", "10.9.8.50", vendor="Acme")
    known = known_of(inventory)
    assert [s.ip for s in known.factory_sightings] == [FACTORY_GATEWAY, "192.168.31.123"]
    f = finding(run(Fleet(), known), "factory_subnet_seen")
    assert f.confidence == "INFERRED" and f.severity == "warning"  # seen long ago
    assert FACTORY_GATEWAY in evidence(f) and "192.168.31.123" in evidence(f)
    assert "10.9.8.50" not in evidence(f) and str(FACTORY_SUBNET) in f.title
    assert "lease log" in f.next_check


def test_a_factory_subnet_device_online_now_is_critical(inventory: Inventory) -> None:
    seed(inventory, "02:00:00:00:00:b2", "192.168.31.123", vendor="Acme", at=from_epoch(NOW - 60))
    f = finding(run(Fleet(), known_of(inventory)), "factory_subnet_seen")
    assert f.severity == "critical" and "online now" in evidence(f)


def test_no_factory_subnet_finding_on_a_clean_inventory(mesh_inventory: Inventory) -> None:
    assert "factory_subnet_seen" not in codes(incident(mesh_inventory))


# ── who counts as a node ─────────────────────────────────────────────────────
def test_candidates_from_the_inventory(inventory: Inventory) -> None:
    seed(inventory, ROOT_MAC, ROOT_IP, facts=ROOT_FACTS)
    seed(inventory, CHILD_MAC, CHILD_IP, names=["MiWiFi-RD28-srv"])
    seed(inventory, THIRD_MAC, THIRD_IP, reserved=THIRD_IP)
    seed(inventory, "02:00:00:00:00:c1", "10.9.8.60")  # a Xiaomi phone or vacuum
    seed(inventory, "02:00:00:00:00:c2", "10.9.8.61", vendor="Acme", reserved="10.9.8.61")
    seed(inventory, "02:00:00:00:00:c3", "10.9.8.62", vendor="Acme", facts={"miwifi": {"is_ap": 1}})
    known = known_of(inventory)
    by_ip = {n.ip: n for n in known.nodes}
    assert set(by_ip) == {ROOT_IP, CHILD_IP, THIRD_IP, "10.9.8.62"}
    assert by_ip[ROOT_IP].strength == "facts" and by_ip[ROOT_IP].role == "root"
    assert by_ip[CHILD_IP].strength == "name"
    assert by_ip[THIRD_IP].strength == "reservation" and by_ip[THIRD_IP].reserved_ip == THIRD_IP
    assert by_ip["10.9.8.62"].strength == "facts"  # the Xiaomi router lists it as a mesh node
    root = by_ip[ROOT_IP]
    assert (root.last_seen, root.last_seen_ip, root.rom, root.placement) == (
        OCT,
        ROOT_IP,
        "1.0.148",
        "Study",
    )
    assert (root.name, root.hardware, root.ap, root.clients) == ("root_0001", "RD28", True, 15)
    assert known.last_discover == OCT


def test_a_plain_xiaomi_device_is_never_probed(inventory: Inventory) -> None:
    seed(inventory, "02:00:00:00:00:c1", "10.9.8.60")
    fleet = Fleet()  # any probe fails the test
    report = run(fleet, known_of(inventory))
    assert report.nodes == [] and report.findings == [] and fleet.asked == []


def test_a_silent_reserved_xiaomi_device_is_only_a_guess(inventory: Inventory) -> None:
    seed(inventory, THIRD_MAC, THIRD_IP, reserved=THIRD_IP)
    report = run(
        Fleet({THIRD_IP: dead(THIRD_IP)}), known_of(inventory), {THIRD_IP: (None, "FAILED")}
    )
    node = only_node(report)
    assert node.identity_from == "guess" and node.model is None and not node.reachable
    f = finding(report, "node_unreachable")
    assert (f.severity, f.confidence) == ("info", "INFERRED")
    assert "reserv" in evidence(f).lower() and "OUI" in evidence(f)


def test_a_reserved_xiaomi_device_that_is_no_router_is_dropped(inventory: Inventory) -> None:
    seed(inventory, THIRD_MAC, THIRD_IP, reserved=THIRD_IP)
    printer = NodeFake(THIRD_IP, {"code": 0, "model": "acme.printer"}, None)
    report = run(Fleet({THIRD_IP: printer}), known_of(inventory))
    assert report.nodes == [] and report.findings == []


def test_a_reserved_xiaomi_device_that_answers_is_promoted(inventory: Inventory) -> None:
    seed(inventory, CHILD_MAC, CHILD_IP, reserved=CHILD_IP)
    report = run(
        Fleet({CHILD_IP: child_node()}), known_of(inventory), {CHILD_IP: (CHILD_MAC, "STALE")}
    )
    node = only_node(report)
    assert node.identity_from == "live" and node.model == "xiaomi.router.rd28"
    assert node.reachable and node.mac == CHILD_MAC


def test_a_named_node_with_no_facts_is_a_real_candidate(inventory: Inventory) -> None:
    seed(inventory, CHILD_MAC, CHILD_IP, names=["MiWiFi-RD28-srv"])
    report = run(Fleet({CHILD_IP: dead(CHILD_IP)}), known_of(inventory))
    f = finding(report, "node_unreachable")
    assert f.severity == "warning" and f.confidence == "CONFIRMED"
    assert only_node(report).name == "MiWiFi-RD28-srv"


def test_the_address_now_answers_as_another_xiaomi_device(mesh_inventory: Inventory) -> None:
    """The root's address answers as a Xiaomi box with a different MAC: the root is gone."""
    other_box = "02:00:00:00:09:77"  # not a MAC of the root's box
    fleet = Fleet({ROOT_IP: router_node(ROOT_IP), CHILD_IP: child_node()})
    table = {ROOT_IP: (other_box, "REACHABLE"), CHILD_IP: (CHILD_MAC, "REACHABLE")}
    report = run(fleet, known_of(mesh_inventory), table)
    by_mac = {n.mac: n for n in report.nodes}
    assert by_mac[other_box].reachable and by_mac[other_box].in_inventory is False
    assert by_mac[ROOT_MAC].state == "unreachable"
    assert "answers as" in evidence(finding(report, "node_unreachable"))


def test_an_address_that_answers_but_not_as_xiaomi(mesh_inventory: Inventory) -> None:
    other = NodeFake(ROOT_IP, {"model": "some.other.box", "code": 0}, None)
    report = run(Fleet({ROOT_IP: other, CHILD_IP: child_node()}), known_of(mesh_inventory))
    assert row(report, ROOT_IP).state == "not-xiaomi"
    f = finding(report, "address_not_xiaomi")
    assert f.severity == "warning" and f.confidence == "INFERRED" and ROOT_IP in f.title


def test_garbage_answers_are_not_a_node() -> None:
    garbage = NodeFake(CHILD_IP, "<html>login</html>", None)
    node = only_node(run(Fleet({CHILD_IP: garbage}), hosts=[CHILD_IP]))
    assert node.state == "not-xiaomi" and not node.reachable and node.error


def test_something_that_is_not_http_is_not_a_crash() -> None:
    class NotHttp(NodeFake):
        def get(self, path: str) -> str:
            raise http.client.BadStatusLine("\x16\x03\x01")  # a TLS hello answering on port 80

    node = only_node(run(Fleet({CHILD_IP: NotHttp(CHILD_IP)}), hosts=[CHILD_IP]))
    assert node.state == "not-xiaomi" and node.error and "BadStatusLine" in node.error


def test_a_hostile_topology_cannot_aim_a_probe_at_a_bad_address() -> None:
    root = root_node()
    root.topo = copy.deepcopy(root.topo)
    bad = ["fe80::1", "10.9.8.5/../x", "not an ip", "10.9.8.300", "", None, 7]
    root.topo["graph"]["leafs"] = [{"ip": ip} for ip in bad]
    fleet = Fleet({ROOT_IP: root})  # any other probe fails the test
    report = run(fleet, hosts=[ROOT_IP])
    assert fleet.asked == [ROOT_IP] and len(report.nodes) == 1


@pytest.mark.parametrize(
    "host", ["", "10.9.8.3/../x", "a b", "10.9.8.3:80", "[::1]", "-x", "a" * 300]
)
def test_a_malformed_node_argument_is_refused(host: str) -> None:
    with pytest.raises(UsageError):
        run(Fleet(), hosts=[host])


def test_a_garbled_address_in_the_inventory_is_no_address(inventory: Inventory) -> None:
    seed(inventory, ROOT_MAC, "not-an-ip", facts=ROOT_FACTS)
    with inventory.db:
        inventory.db.execute("UPDATE discovery SET value = '{}' WHERE source = 'miwifi_topo'")
    (node,) = known_of(inventory).nodes
    assert node.ip is None


MAC_OF_HOST = {ROOT_IP: ROOT_MAC, CHILD_IP: CHILD_MAC, THIRD_IP: THIRD_MAC}


def stored_logins(sandbox: Path, routers: dict[str, dict[str, str]]) -> None:
    """Store these logins the way `router login` does: under the MAC of the router answering
    at each host (the fake LAN's neighbour table knows it), never under the address."""
    lan = world.WORLD
    assert isinstance(lan, FakeLan)
    for host, login in routers.items():
        mac = MAC_OF_HOST.get(host) or f"02:00:00:00:99:{int(host.rsplit('.', 1)[1]):02x}"
        lan.add(host, mac)
        lan.table[host] = (mac, "REACHABLE")
        credentials.store(
            mac,
            login["driver"],
            login["username"],
            login.get("password", ""),
            name=host,
            make_default=False,
        )


def miwifi_login(host: str) -> dict[str, dict[str, str]]:
    return {host: {"driver": "miwifi", "username": "admin", "password": "hunter2"}}


def test_credentials_hosts_are_nodes_too(sandbox: Path) -> None:
    stored_logins(
        sandbox,
        {**miwifi_login(CHILD_IP), GATEWAY: {"driver": "ubee_evw32c", "username": "admin"}},
    )
    known = known_mesh_nodes()
    assert [(n.ip, n.basis, n.strength) for n in known.nodes] == [
        (CHILD_IP, "credentials", "configured")
    ]


def test_an_inventory_node_is_not_added_twice_from_the_credentials(
    sandbox: Path, mesh_inventory: Inventory
) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    assert sorted(n.ip or "" for n in known_mesh_nodes().nodes) == [ROOT_IP, CHILD_IP]


def test_known_nodes_never_create_the_database(sandbox: Path) -> None:
    known = known_mesh_nodes()
    assert known.nodes == [] and known.last_discover is None
    assert not (sandbox / "inv.sqlite3").exists()


def test_an_unreadable_inventory_is_a_note_not_a_crash(sandbox: Path) -> None:
    (sandbox / "inv.sqlite3").write_text("this is not a database")
    report = mesh_health(hosts=[], transport=Fleet().factory, neighbors=arp({}), now=NOW)
    assert report.nodes == [] and "could not be read" in report.notes[0]


def test_one_probe_per_node_however_often_it_is_named(mesh_inventory: Inventory) -> None:
    child = child_node()
    fleet = Fleet({ROOT_IP: dead(ROOT_IP), CHILD_IP: child})
    run(fleet, known_of(mesh_inventory), hosts=[CHILD_IP, f"http://{CHILD_IP}/", ROOT_IP])
    assert sorted(fleet.asked) == [ROOT_IP, CHILD_IP]
    assert child.gets == [INIT_INFO, TOPO_GRAPH]


# ── hard limits ──────────────────────────────────────────────────────────────
def test_a_hanging_node_cannot_stall_the_report() -> None:
    release = threading.Event()

    class Hang(NodeFake):
        def get(self, path: str) -> str:
            release.wait(10)
            return super().get(path)

    node = Hang(CHILD_IP, child_node().init, None)
    started = time.monotonic()
    try:
        report = run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP], timeout=0.05, budget=0.3)
    finally:
        release.set()
    assert time.monotonic() - started < 3
    silent = only_node(report)
    assert silent.state == "unreachable" and silent.error and "timed out" in silent.error


def test_each_node_is_probed_with_public_reads_only() -> None:
    root, child = root_node(), child_node()
    run(Fleet({ROOT_IP: root, CHILD_IP: child}), hosts=[ROOT_IP])
    for node in (root, child):
        assert node.sent == []  # no login, no write of any kind
        assert node.gets == [INIT_INFO, TOPO_GRAPH]


def test_a_dead_node_costs_one_request() -> None:
    node = dead(ROOT_IP)
    run(Fleet({ROOT_IP: node}), hosts=[ROOT_IP])
    assert node.gets == [INIT_INFO]


def test_a_probe_bug_is_not_swallowed() -> None:
    class Broken(NodeFake):
        def get(self, path: str) -> str:
            raise ZeroDivisionError("a bug, not a network error")

    with pytest.raises(ZeroDivisionError):
        run(Fleet({CHILD_IP: Broken(CHILD_IP)}), hosts=[CHILD_IP])


# ── the admin session (opt-in) ───────────────────────────────────────────────
def status_fixture() -> dict[str, Any]:
    data: dict[str, Any] = json.loads((SATELLITE / "misystem_status.json").read_text())
    data["upTime"] = "68400.50"  # 19 hours
    return data


def test_login_adds_uptime_and_closes_the_session(sandbox: Path) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=status_fixture())
    report = run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP], login=True)
    only = only_node(report)
    assert only.uptime_s == 68400 and only.booted_at == from_epoch(NOW - 68400)
    assert only.mac == "02:00:00:00:00:a1"  # the node's own LAN MAC, from the session
    assert [r.kind for r in node.sent] == ["login", "logout"]  # one session, closed
    assert node.gets.count(INIT_INFO) == 1  # the login reused the answer in hand
    blob = json.dumps(report.to_dict()) + str(report)
    assert "hunter2" not in blob and "0123abcd" not in blob
    assert dict(node.sent[0].fields)["password"] not in blob  # nor the hashed password


def test_login_false_never_opens_a_session(sandbox: Path) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=status_fixture())
    report = run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP], login=False)
    assert node.sent == [] and only_node(report).admin == "off" and report.notes == []


def test_a_stored_password_is_used_without_asking_for_it(sandbox: Path) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=status_fixture())
    only = only_node(run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP]))
    assert only.admin == "read" and only.uptime_s == 68400
    assert [r.kind for r in node.sent] == ["login", "logout"]


def test_a_rejected_login_leaves_the_node_online(sandbox: Path) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=None)  # the fake rejects the login
    report = run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP], login=True)
    only = only_node(report)
    assert only.reachable and only.uptime_s is None and only.admin == "failed"
    assert any("login failed" in line for line in only.evidence)
    assert [r.kind for r in node.sent] == ["login"]  # nothing to log out of


def test_login_only_uses_a_stored_password_for_that_node(sandbox: Path) -> None:
    stored_logins(sandbox, miwifi_login("10.9.8.99"))  # a different node's
    node = child_node(status=status_fixture())
    report = run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP], login=True)
    only = only_node(report)
    assert node.sent == [] and only.uptime_s is None and only.admin == "skipped"
    command = f"`router login --driver miwifi --host {CHILD_IP} --no-default`"
    assert [n for n in report.notes if command in n]  # the note names the command that fixes it


# ── the JSON contract ────────────────────────────────────────────────────────
NODE_KEYS = {
    "ip", "mac", "state", "reachable", "basis", "identity_from", "in_inventory",
    "model", "hardware", "display_name", "rom", "region", "country", "name", "placement",
    "mode", "mode_confidence", "role", "role_confidence", "topo_mode", "initialized",
    "clients", "uptime_s", "booted_at", "last_seen", "last_seen_source", "last_seen_age_s",
    "admin", "netmode", "lan_ip", "dhcp_server",
    "error", "evidence",
}  # fmt: skip
FINDING_KEYS = {"code", "severity", "title", "evidence", "confidence", "next_check", "nodes"}


def test_json_contract(mesh_inventory: Inventory) -> None:
    data = json.loads(json.dumps(incident(mesh_inventory).to_dict()))
    assert set(data) == {"generated_at", "inventory", "summary", "nodes", "findings", "notes"}
    assert data["generated_at"] == from_epoch(NOW)
    (note,) = data["notes"]  # the child has no stored login: the note names the command
    assert f"router login --driver miwifi --host {CHILD_IP} --no-default" in note
    assert data["inventory"] == {
        "last_discover": OCT,
        "last_poll": None,
        "age_s": NOW - to_epoch(OCT),
    }
    assert data["summary"] == {
        "nodes": 2,
        "reachable": 1,
        "unreachable": 1,
        "roots": 1,
        "children": 1,
        "router_mode": 0,
        "findings": {"critical": 1, "warning": 2, "info": 1},
    }
    for node in data["nodes"]:
        assert set(node) == NODE_KEYS
        assert node["state"] in {"online", "unreachable", "not-xiaomi"}
        assert node["mode"] in {"ap", "router", "unknown"}
        assert node["role"] in {"root", "child", "unknown"}
        assert node["mode_confidence"] in {"CONFIRMED", "INFERRED"}
        assert node["role_confidence"] in {"CONFIRMED", "INFERRED"}
        assert node["identity_from"] in {"live", "inventory", "guess"}
        assert node["basis"] in {"inventory", "credentials", "argument", "topology", "address"}
    for item in data["findings"]:
        assert set(item) == FINDING_KEYS
        assert item["severity"] in {"critical", "warning", "info"}
        assert item["confidence"] in {"CONFIRMED", "INFERRED"}
        assert isinstance(item["evidence"], list) and isinstance(item["nodes"], list)


def test_ids_and_serials_never_reach_the_report() -> None:
    node = child_node()
    blob = json.dumps(run(Fleet({CHILD_IP: node}), hosts=[CHILD_IP]).to_dict())
    for secret in (node.init["routerId"], node.init["id"], "SYNTHETIC", "imei", "miioDid"):
        assert secret not in blob


def test_an_empty_report_is_valid_json() -> None:
    data = run(Fleet()).to_dict()
    assert data["nodes"] == [] and data["findings"] == []
    assert data["summary"]["nodes"] == 0 and data["inventory"]["last_discover"] is None


# ── the command ──────────────────────────────────────────────────────────────
class Net:
    """HttpTransport's wire, replaced: host -> NodeFake; any other host has no route."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, nodes: Mapping[str, NodeFake]) -> None:
        def do(transport: HttpTransport, request: HttpRequest, upgraded: bool = False) -> str:
            host = transport.base_url.split("://", 1)[-1]
            if host not in nodes:
                raise NetworkError(
                    what=f"could not reach {transport.base_url}",
                    why="[Errno 113] No route to host",
                    how="",
                )
            return nodes[host].get(request.path)

        monkeypatch.setattr(HttpTransport, "_do", do)
        monkeypatch.setattr(
            "router_cli.lan.sweep.neighbors",
            lambda iface=None: {
                ROOT_IP: Neighbor(ROOT_IP, None, "FAILED"),
                CHILD_IP: Neighbor(CHILD_IP, CHILD_MAC, "REACHABLE"),
            },
        )


def cli_run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = cli.main(["mesh", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def test_command_json_and_exit_code_for_a_dead_node(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mesh_inventory: Inventory
) -> None:
    Net(monkeypatch, {CHILD_IP: child_node()})
    code, out, _ = cli_run(capsys, "--json", "--timeout", "1")
    data = json.loads(out)
    assert code == 7  # a known node does not answer
    assert [n["ip"] for n in data["nodes"]] == [ROOT_IP, CHILD_IP]
    assert data["summary"]["unreachable"] == 1
    assert data["findings"][0]["code"] == "node_unreachable"


def test_command_exit_zero_when_every_node_answers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Net(monkeypatch, {CHILD_IP: child_node()})
    code, out, _ = cli_run(capsys, "--node", CHILD_IP, "--json")
    assert code == 0 and json.loads(out)["summary"]["reachable"] == 1


def test_command_exit_seven_when_a_named_node_is_silent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Net(monkeypatch, {})
    code, out, _ = cli_run(capsys, "--node", "10.9.8.77", "--json")
    assert code == 7 and json.loads(out)["nodes"][0]["identity_from"] == "guess"


def test_command_exit_zero_when_only_a_guess_is_silent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], inventory: Inventory
) -> None:
    seed(inventory, THIRD_MAC, THIRD_IP, reserved=THIRD_IP)  # a reserved Xiaomi OUI, nothing more
    Net(monkeypatch, {})
    code, out, _ = cli_run(capsys, "--json")
    data = json.loads(out)
    assert code == 0 and data["summary"]["unreachable"] == 1
    assert [f["severity"] for f in data["findings"]] == ["info"]


def test_command_with_nothing_to_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    Net(monkeypatch, {})
    code, out, err = cli_run(capsys)
    assert code == 5 and out == "" and "no Xiaomi mesh node" in err and "--node" in err
    code, out, err = cli_run(capsys, "--json")
    assert code == 5 and json.loads(out)["nodes"] == [] and "no Xiaomi mesh node" in err


def test_command_rejects_a_nonsense_timeout(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["mesh", "--timeout", "0"]) == 2
    assert "--timeout" in capsys.readouterr().err


def test_command_rejects_a_nonsense_node(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["mesh", "--node", "not a host"]) == 2
    assert "not a node address" in capsys.readouterr().err


def test_command_text_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], mesh_inventory: Inventory
) -> None:
    Net(monkeypatch, {CHILD_IP: child_node()})
    code, out, _ = cli_run(capsys, "--timeout", "1")
    assert code == 7
    assert "UNREACHABLE" in out and ROOT_IP in out and CHILD_IP in out
    assert "RD28" in out and "1.0.180" in out and "second_0002" in out
    assert "[critical]" in out and "CONFIRMED" in out and "next:" in out
    assert "child?" in out  # an inferred role carries its question mark
    assert "root_0001*" in out  # a value only the inventory knew carries a star
    stale = human_duration(time.time() - to_epoch(OCT), units=1)
    assert "inventory last refreshed" in out and stale in out
    assert "hunter2" not in out


def test_command_text_report_with_nothing_wrong(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    child = child_node()
    child.init = {**child.init, "child_router": "1"}
    Net(monkeypatch, {ROOT_IP: root_node(), CHILD_IP: child})
    code, out, _ = cli_run(capsys, "--node", ROOT_IP)
    assert code == 0 and "no findings" in out


def test_command_help_documents_every_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        cli.main(["mesh", "--help"])
    assert stop.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--json", "--node", "--timeout", "--no-login"):
        assert flag in out
    assert "exit codes" in out and "public" in out and "read-only" in out.lower()


def test_command_logs_in_with_a_stored_password_by_default(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], sandbox: Path
) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=status_fixture())
    Net(monkeypatch, {CHILD_IP: node})
    # HttpTransport._do is faked, so the login and logout go through the node's own send()
    monkeypatch.setattr(HttpTransport, "send", lambda self, request: node.send(request))
    code, out, _ = cli_run(capsys, "--node", CHILD_IP, "--json")
    data = json.loads(out)
    assert code == 0 and data["nodes"][0]["uptime_s"] == 68400
    assert "hunter2" not in out and "0123abcd" not in out


def test_command_no_login_flag_stays_anonymous(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], sandbox: Path
) -> None:
    stored_logins(sandbox, miwifi_login(CHILD_IP))
    node = child_node(status=status_fixture())
    Net(monkeypatch, {CHILD_IP: node})
    monkeypatch.setattr(HttpTransport, "send", lambda self, request: node.send(request))
    code, out, _ = cli_run(capsys, "--node", CHILD_IP, "--json", "--no-login")
    assert code == 0 and node.sent == []
    assert json.loads(out)["nodes"][0]["admin"] == "off"


# ── what the admin session adds: network mode, LAN address, DHCP server, node list ──
LAN_AP = {"code": 0, "info": {"ipv4": [{"ip": CHILD_IP, "mask": "255.255.255.0"}]}}


def admin_run(sandbox: Path, node: NodeFake, host: str = CHILD_IP) -> MeshReport:
    stored_logins(sandbox, miwifi_login(host))
    return run(Fleet({host: node}), hosts=[host])


def test_admin_netmode_agreeing_with_the_public_flag_keeps_the_mode_confirmed(
    sandbox: Path,
) -> None:
    node = child_node(status=status_fixture(), admin={"xqnetwork/get_netmode": {"netmode": "2"}})
    only = only_node(admin_run(sandbox, node))
    assert (only.netmode, only.mode, only.mode_confidence) == ("lanapmode", "ap", "CONFIRMED")
    assert any("get_netmode netmode=lanapmode" in line for line in only.evidence)
    assert only.admin == "read"


def test_admin_netmode_fills_a_missing_public_flag(sandbox: Path) -> None:
    node = child_node(
        status=status_fixture(), admin={"xqnetwork/get_netmode": {"netmode": "wifiapmode"}}
    )
    del node.init["wifi_ap"]
    only = only_node(admin_run(sandbox, node))
    assert (only.mode, only.mode_confidence) == ("ap", "INFERRED")


def test_admin_netmode_that_names_no_mode_changes_nothing(sandbox: Path) -> None:
    node = child_node(status=status_fixture(), admin={"xqnetwork/get_netmode": {"netmode": 3}})
    only = only_node(admin_run(sandbox, node))
    assert (only.netmode, only.mode, only.mode_confidence) == ("whc_re", "ap", "CONFIRMED")
    assert any("names no router or access-point mode" in line for line in only.evidence)


def test_admin_netmode_contradicting_the_public_flag_leaves_the_mode_unknown(
    sandbox: Path,
) -> None:
    node = router_node(status=status_fixture(), admin={"xqnetwork/get_netmode": {"netmode": 2}})
    report = admin_run(sandbox, node, THIRD_IP)
    only = only_node(report)
    assert (only.mode, only.mode_confidence) == ("unknown", "INFERRED")
    assert any("the signals disagree" in line for line in only.evidence)
    assert "node_router_mode" not in codes(report)


def test_a_bridged_node_whose_dhcp_server_is_on_is_a_finding(sandbox: Path) -> None:
    node = child_node(
        status=status_fixture(),
        admin={
            "xqnetwork/lan_info": LAN_AP,
            "xqnetwork/lan_dhcp": {"code": 0, "info": {"ignore": "0", "start": "100"}},
        },
    )
    report = admin_run(sandbox, node)
    f = finding(report, "node_dhcp_server")
    assert (f.severity, f.confidence) == ("warning", "INFERRED")
    assert "xqnetwork/lan_dhcp: info.ignore='0'" in evidence(f)
    assert "its DHCP server is ON" in evidence(f)
    only = only_node(report)
    assert only.dhcp_server is True and only.lan_ip == CHILD_IP


def test_a_bridged_node_with_dhcp_off_is_no_finding(sandbox: Path) -> None:
    node = child_node(
        status=status_fixture(), admin={"xqnetwork/lan_dhcp": {"info": {"ignore": 1}}}
    )
    report = admin_run(sandbox, node)
    assert "node_dhcp_server" not in codes(report)
    assert only_node(report).dhcp_server is False


def test_the_router_mode_finding_carries_what_the_admin_api_says(sandbox: Path) -> None:
    lan = {"info": {"ipv4": [{"ip": "192.168.31.1", "mask": "255.255.255.0"}]}}
    node = router_node(
        status=status_fixture(),
        admin={"xqnetwork/lan_info": lan, "xqnetwork/lan_dhcp": {"info": {"ignore": "0"}}},
    )
    f = finding(admin_run(sandbox, node, THIRD_IP), "node_router_mode")
    assert f.severity == "critical"
    text = evidence(f)
    assert "192.168.31.1" in text and "inside the factory subnet" in text
    assert "DHCP server is ON" in text


def test_the_node_list_comes_from_the_admin_api_where_topo_graph_is_not_public(
    sandbox: Path,
) -> None:
    root = NodeFake(
        ROOT_IP,
        fx("root_ap", "xqsystem_init_info"),
        None,  # the public topo_graph answers 404
        status=status_fixture(),
        admin={"misystem/topo_graph": fx("root_ap", "misystem_topo_graph")},
    )
    stored_logins(sandbox, miwifi_login(ROOT_IP))
    report = run(Fleet({ROOT_IP: root, CHILD_IP: child_node()}), hosts=[ROOT_IP])
    assert (row(report, ROOT_IP).role, row(report, ROOT_IP).role_confidence) == (
        "root",
        "CONFIRMED",
    )
    assert any(g.endswith("/api/misystem/topo_graph") and ";stok=" in g for g in root.gets)
    assert row(report, CHILD_IP).basis == "topology"  # the root's node list named it


def test_without_a_stored_login_the_notes_name_the_command_that_stores_one() -> None:
    report = run(Fleet({CHILD_IP: child_node()}), hosts=[CHILD_IP])
    (note,) = report.notes
    assert f"`router login --driver miwifi --host {CHILD_IP} --no-default`" in note
    assert only_node(report).admin == "skipped"


@pytest.mark.parametrize(
    ("answer", "word"),
    [
        ({"netmode": "2"}, "lanapmode"),
        ({"netmode": 1}, "wifiapmode"),
        ({"netmode": "whc_re"}, "whc_re"),
        ({"netmode": 4}, "whc_cap"),
        ({"netmode": "LanApMode"}, "lanapmode"),
        ({"netmode": 0}, "0"),
        ({"netmode": "x" * 80}, "x" * 32),
        ({"netmode": True}, None),
        ({"netmode": ""}, None),
        ({"code": 0}, None),
        ([], None),
        (None, None),
        ("netmode", None),
    ],
)
def test_parse_netmode(answer: Any, word: str | None) -> None:
    assert parse_netmode(answer) == word


@pytest.mark.parametrize(
    ("lan_dhcp", "on", "where"),
    [
        ({"ignore": "0"}, True, "ignore='0'"),
        ({"ignore": 1}, False, "ignore=1"),
        ({"info": {"dhcp4Enabled": True}}, True, "info.dhcp4Enabled=True"),
        ({"dhcpEnabled": "0"}, False, "dhcpEnabled='0'"),
        ([{"ignore": 0}], True, "[0].ignore=0"),
        ({"ignore": "maybe"}, None, None),
        ({"ignore": [1]}, None, None),
        ({"enabled": 1}, None, None),
        ({}, None, None),
        (None, None, None),
    ],
)
def test_parse_admin_dhcp_flag(lan_dhcp: Any, on: bool | None, where: str | None) -> None:
    facts = parse_admin(None, None, lan_dhcp)
    assert facts.dhcp_server is on
    assert facts.dhcp_from == (f"xqnetwork/lan_dhcp: {where}" if where else None)


@pytest.mark.parametrize(
    ("lan_info", "ip"),
    [
        ({"info": {"ipv4": [{"ip": "10.9.8.3", "mask": "255.255.255.0"}]}}, "10.9.8.3"),
        ({"lanIp": [{"ip": "10.9.8.3"}]}, "10.9.8.3"),
        ({"ip": {"ip": "10.9.8.3"}}, "10.9.8.3"),
        ({"info": {"ip": "999.1.1.1"}}, None),
        ({"ip": "not an address"}, None),
        ({}, None),
    ],
)
def test_parse_admin_lan_address(lan_info: Any, ip: str | None) -> None:
    assert parse_admin(None, lan_info, None).lan_ip == ip


def test_parse_admin_bounds_the_depth_of_an_untrusted_answer() -> None:
    answer: Any = {"ip": "10.9.8.3"}
    for _ in range(5000):
        answer = {"x": answer}
    assert parse_admin(None, answer, answer).lan_ip is None
