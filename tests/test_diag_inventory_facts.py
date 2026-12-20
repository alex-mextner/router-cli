"""What the inventory database says, read without touching it."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from router_cli.diagnostics.inventory_facts import InventoryUnavailable, load_inventory
from router_cli.inventory import Inventory, Sighting, from_epoch

T0 = 1_780_000_000
GW = "02:00:00:00:00:01"
GW2 = "02:00:00:00:00:02"
ROOT = "02:00:00:00:00:13"
CHILD = "02:00:00:00:00:20"
LAPTOP = "02:00:00:00:00:30"
GW_IP, ROOT_IP, CHILD_IP = "192.0.2.1", "192.0.2.13", "192.0.2.20"

INFO = {
    "model": "xiaomi.router.rd28",
    "display_name": "Xiaomi Mesh System AX3000 NE",
    "romversion": "1.0.180",
}


def moment(sweep: int) -> datetime:
    return datetime.fromtimestamp(T0 + sweep * 300, UTC)


def sweep(inv: Inventory, n: int, sightings: list[Sighting]) -> None:
    inv.record_discovery(sightings, at=from_epoch(T0 + n * 300))


def build(tmp_path: Path, sweeps: int = 120, *, root_until: int | None = None) -> Path:
    path = tmp_path / "inv.sqlite3"
    with Inventory(path) as inv:
        for n in range(sweeps):
            seen = [
                Sighting(GW, GW_IP, facts={"net": {"gateway": 1}}),
                Sighting(
                    CHILD,
                    CHILD_IP,
                    facts={
                        "miwifi_info": {
                            **INFO,
                            "wifi_ap": "1",
                            "mesh_root": 0,
                            "routername": "second",
                        },
                        "miwifi_topo": {"locale": "Bedroom", "root": False, "ip": CHILD_IP},
                    },
                ),
            ]
            if root_until is None or n < root_until:
                seen.append(
                    Sighting(
                        ROOT,
                        ROOT_IP,
                        facts={
                            "miwifi_info": {
                                **INFO,
                                "wifi_ap": "0",
                                "mesh_root": 1,
                                "routername": "root",
                            },
                            "miwifi_topo": {"locale": "Hall", "root": True},
                        },
                    )
                )
            if n % 2 == 0:
                seen.append(Sighting(LAPTOP, "192.0.2.30"))
            sweep(inv, n, seen)
    return path


def test_a_missing_database_is_unavailable_with_the_fix(tmp_path: Path) -> None:
    with pytest.raises(InventoryUnavailable, match="router discover"):
        load_inventory(tmp_path / "nope.sqlite3", moment(0))
    assert not (tmp_path / "nope.sqlite3").exists()  # asking did not create it


def test_a_file_that_is_not_a_database_is_unavailable(tmp_path: Path) -> None:
    junk = tmp_path / "junk.sqlite3"
    junk.write_text("this is not sqlite")
    with pytest.raises(InventoryUnavailable):
        load_inventory(junk, moment(0))


def test_facts_of_a_live_inventory(tmp_path: Path) -> None:
    path = build(tmp_path)
    before = path.read_bytes()
    facts = load_inventory(path, moment(121), gateway_ip=GW_IP)
    assert path.read_bytes() == before  # read-only: not one byte changed
    assert facts.sweeps_in_window == 120
    assert facts.last_sweep == datetime.fromisoformat(from_epoch(T0 + 119 * 300))
    assert facts.gateway is not None and facts.gateway.mac == GW and facts.gateway.ip == GW_IP
    assert facts.gateway.online and facts.gateway.presence == 1.0
    assert [h.mac for h in facts.holders[GW_IP]] == [GW]


def test_mesh_nodes_with_what_they_reported(tmp_path: Path) -> None:
    facts = load_inventory(build(tmp_path), moment(121))
    root, child = sorted(facts.mesh_nodes, key=lambda n: n.mac)
    assert (root.mac, root.ip, root.name, root.location) == (ROOT, ROOT_IP, "root", "Hall")
    assert root.ap_mode is False and root.root is True  # router mode: a finding
    assert root.rom == "1.0.180" and root.model == "Xiaomi Mesh System AX3000 NE"
    assert (child.ap_mode, child.root, child.location) == (True, False, "Bedroom")
    assert child.online and root.online


def test_a_node_that_stopped_answering_is_offline_with_its_last_sighting(tmp_path: Path) -> None:
    path = build(tmp_path, sweeps=120, root_until=60)
    facts = load_inventory(path, moment(121))
    root = next(n for n in facts.mesh_nodes if n.mac == ROOT)
    assert not root.online
    assert root.last_seen == datetime.fromisoformat(from_epoch(T0 + 59 * 300))


def test_always_on_devices_are_the_ones_in_nearly_every_sweep(tmp_path: Path) -> None:
    facts = load_inventory(build(tmp_path), moment(121))
    macs = {d.mac for d in facts.always_on}
    assert macs == {GW, CHILD, ROOT}  # the laptop was in half of them
    assert facts.always_on and all(
        d.presence is not None and d.presence >= 0.9 for d in facts.always_on
    )


def test_too_few_sweeps_to_call_anything_always_on(tmp_path: Path) -> None:
    facts = load_inventory(build(tmp_path, sweeps=20), moment(21))
    assert facts.always_on == () and facts.sweeps_in_window == 20


def test_a_stale_inventory_has_no_window_data_but_still_knows_its_gear(tmp_path: Path) -> None:
    path = build(tmp_path)
    now = moment(0) + timedelta(days=70)  # long after the last sweep
    facts = load_inventory(path, now, gateway_ip=GW_IP)
    assert facts.sweeps_in_window == 0 and facts.always_on == ()
    assert facts.last_sweep is not None and now - facts.last_sweep > timedelta(days=60)
    assert {n.mac for n in facts.mesh_nodes} == {ROOT, CHILD}
    assert facts.gateway is not None and facts.gateway.presence is None


def test_every_mac_that_held_the_gateway_address(tmp_path: Path) -> None:
    path = tmp_path / "inv.sqlite3"
    with Inventory(path) as inv:
        for n in range(10):
            sweep(inv, n, [Sighting(GW, GW_IP, facts={"net": {"gateway": 1}})])
        for n in range(10, 20):  # the ISP swapped the box: same address, another MAC
            sweep(inv, n, [Sighting(GW2, GW_IP, facts={"net": {"gateway": 1}})])
    facts = load_inventory(path, moment(21), gateway_ip=GW_IP)
    assert [h.mac for h in facts.holders[GW_IP]] == [GW, GW2]
    assert facts.holders[GW_IP][0].last_seen == datetime.fromisoformat(from_epoch(T0 + 9 * 300))
    assert facts.holders[GW_IP][1].first_seen == datetime.fromisoformat(from_epoch(T0 + 10 * 300))


def test_services_that_fail_their_health_check_on_online_devices(tmp_path: Path) -> None:
    path = build(tmp_path, root_until=60)  # the root went offline half way
    with Inventory(path) as inv:
        checked = from_epoch(T0 + 119 * 300)
        web = {"port": 8123, "scheme": "http", "title": "Home", "reachable": True}
        inv.save_scan(LAPTOP, "192.0.2.30", [8123], [web], checked)
        inv.save_scan(
            CHILD,
            CHILD_IP,
            [80],
            [{"port": 80, "scheme": "http", "title": "Mesh", "reachable": True}],
            checked,
        )
        inv.save_scan(
            ROOT,
            ROOT_IP,
            [80],
            [{"port": 80, "scheme": "http", "title": "Mesh", "reachable": True}],
            checked,
        )
        inv.update_service_health(LAPTOP, 8123, None, "connection refused", checked)
        inv.update_service_health(ROOT, 80, None, "offline", checked)  # offline device: not news
    facts = load_inventory(path, moment(121))
    (down,) = facts.down_services
    assert (down.mac, down.port, down.error, down.title) == (
        LAPTOP,
        8123,
        "connection refused",
        "Home",
    )
    assert down.checked_at == datetime.fromisoformat(from_epoch(T0 + 119 * 300))
