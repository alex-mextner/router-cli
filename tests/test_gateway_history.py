"""What the inventory remembers about the default gateway, and when a new one is a swap."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from router_cli.inventory import Inventory, Sighting

OLD = "02:00:00:00:aa:10"  # the gateway the inventory knew
OLD_LAN2 = "02:00:00:00:aa:11"  # the same box's second interface
NEW = "02:00:00:00:bb:20"  # the box that replaced it
OTHER = "02:00:00:00:cc:30"


@pytest.fixture
def inv(tmp_path: Path) -> Iterator[Inventory]:
    with Inventory(tmp_path / "inv.sqlite3") as inventory:
        yield inventory


def saw_gateway(inv: Inventory, mac: str, at: str, ip: str = "192.168.0.1") -> None:
    inv.record_discovery([Sighting(mac, ip, facts={"net": {"gateway": 1}})], at=at)


def test_no_history_means_nothing_to_compare(inv: Inventory) -> None:
    assert inv.gateway_history() == []
    assert inv.gateway_change(NEW) is None
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")
    assert inv.gateway_change(None) is None  # the ARP table had no answer: no verdict


def test_history_lists_every_gateway_newest_first_with_its_last_sweep(inv: Inventory) -> None:
    saw_gateway(inv, OLD, "2026-10-07T19:00:00+00:00")
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")  # seen again: its time moves on
    saw_gateway(inv, NEW, "2026-12-17T10:00:00+00:00")
    # facts that are not "this is the gateway" do not count: a gateway's other interface,
    # and an ordinary device
    inv.record_discovery(
        [
            Sighting(OLD_LAN2, "192.168.0.10", facts={"net": {"gateway_iface": 1}}),
            Sighting(OTHER, "192.168.0.50", facts={"net": {"self": 1}}),
        ],
        at="2026-12-17T10:00:00+00:00",
    )
    history = inv.gateway_history()
    assert [(g.mac, g.last_seen) for g in history] == [
        (NEW, "2026-12-17T10:00:00+00:00"),
        (OLD, "2026-10-07T19:21:13+00:00"),
    ]


def test_the_same_gateway_is_not_a_swap(inv: Inventory) -> None:
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")
    assert inv.gateway_change(OLD) is None
    assert inv.gateway_change(OLD.upper()) is None
    # the same box answering from its other interface (neighbouring MAC) is not a swap either
    assert inv.gateway_change(OLD_LAN2) is None


def test_a_new_mac_is_a_swap_the_inventory_has_not_recorded_yet(inv: Inventory) -> None:
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")
    change = inv.gateway_change(NEW)
    assert change is not None and change.recorded is False
    assert change.mac == NEW
    assert (change.previous.mac, change.previous.last_seen) == (OLD, "2026-10-07T19:21:13+00:00")


def test_a_swap_a_discover_run_already_saw_is_recorded(inv: Inventory) -> None:
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")
    saw_gateway(inv, NEW, "2026-12-14T08:00:00+00:00")
    change = inv.gateway_change(NEW)
    assert change is not None and change.recorded is True
    assert change.previous.mac == OLD  # the gateway it replaced, as of its last sweep
    # and the box that was replaced coming back is a swap again, newest first
    back = inv.gateway_change(OLD)
    assert back is not None and back.recorded is False and back.previous.mac == NEW


def test_the_vendor_is_the_oui_vendor_of_each_mac(inv: Inventory) -> None:
    saw_gateway(inv, "a0:44:5c:00:00:01", "2026-12-14T08:00:00+00:00")
    change = inv.gateway_change("40:23:43:00:00:02")
    assert change is not None
    assert change.previous.vendor == "Huawei"
    assert change.vendor and change.vendor != "Huawei"


def test_a_gateway_that_answers_under_a_mac_it_reported_itself_is_not_a_swap(
    inv: Inventory,
) -> None:
    """The ARP table shows another of the box's own MACs (a radio numbered far from the LAN MAC):
    the stored login's MAC list says it is one box, where proximity alone says "swapped"."""
    saw_gateway(inv, OLD, "2026-10-07T19:21:13+00:00")
    far = "02:00:00:00:dd:77"
    assert inv.gateway_change(far) is not None  # numbering alone cannot tell
    assert inv.gateway_change(far, own_macs=(OLD, far)) is None
    # a list that does not name the old gateway is no excuse
    assert inv.gateway_change(far, own_macs=(far, OTHER)) is not None


def test_the_macs_a_stored_login_reported_are_read_without_probing(inv: Inventory) -> None:
    from router_cli import credentials, routers

    far = "02:00:00:00:dd:77"
    credentials.store(far, "openwrt", "root", "pw", macs=[OLD])
    assert set(routers.stored_macs(far)) == {far, OLD}
    assert routers.stored_macs(OTHER) == ()
