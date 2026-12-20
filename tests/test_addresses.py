"""A router is found again by its MAC: the address cache, the resolution chain, and what the user
sees when a DHCP renew moved the box. Everything runs on the in-process fake LAN."""

from __future__ import annotations

import getpass
import json
import stat

import pytest
from fakelan import FakeLan
from huawei_fakes import HuaweiFake

from router_cli import addresses, cli, credentials, routers
from router_cli._errors import NetworkError
from router_cli.inventory import Inventory, Sighting

OLD, NEW = "192.168.0.20", "192.168.0.57"
MAC = "02:00:00:00:01:01"
RADIO = "02:00:00:00:01:02"
OTHER = "02:00:00:00:02:02"


def macs(*extra: str) -> list[str]:
    return [MAC, *extra]


def locate(**kwargs: object) -> addresses.Located:
    return addresses.locate(macs(RADIO), label="the router", **kwargs)  # type: ignore[arg-type]


# ── the chain ────────────────────────────────────────────────────────────────
def test_the_cached_address_costs_one_probe_and_nothing_else(fakelan: FakeLan) -> None:
    fakelan.add(OLD, MAC)
    addresses.remember(MAC, OLD, "host")
    found = locate()
    assert (found.ip, found.via, found.moved_from) == (OLD, "cache", None)
    assert fakelan.calls == [("mac_at", OLD)]  # one probe: no table walk, no sweep


def test_without_a_cache_the_kernel_table_names_the_address_and_one_probe_confirms_it(
    fakelan: FakeLan,
) -> None:
    fakelan.add(OLD, MAC)
    fakelan.table[OLD] = (MAC, "REACHABLE")
    found = locate()
    assert (found.ip, found.via) == (OLD, "neighbour")
    assert fakelan.calls == [("mac_at", OLD)]  # a table entry is a memory: asked once
    assert addresses.previous([MAC]) is not None and addresses.previous([MAC]).ip == OLD  # type: ignore[union-attr]


def test_any_mac_of_the_router_is_the_router(fakelan: FakeLan) -> None:
    fakelan.add(OLD, RADIO)  # it answers as one of its radios
    fakelan.table[OLD] = (RADIO, "REACHABLE")
    assert locate().mac == RADIO


def test_a_dhcp_renew_is_followed_and_said_once(fakelan: FakeLan) -> None:
    fakelan.add(OLD, MAC)
    addresses.remember(MAC, OLD, "host")
    fakelan.move(MAC, NEW)
    found = locate()
    assert (found.ip, found.via, found.moved_from) == (NEW, "sweep", OLD)
    assert addresses.previous([MAC]).ip == NEW  # type: ignore[union-attr]
    again = locate()  # now the cache is right: no move to announce, one probe
    assert (again.ip, again.via, again.moved_from) == (NEW, "cache", None)


def test_the_stale_kernel_entry_of_the_old_address_is_verified_not_trusted(
    fakelan: FakeLan,
) -> None:
    fakelan.add(OLD, MAC)
    fakelan.move(MAC, NEW)  # the table still says MAC is at OLD (STALE)
    found = locate()
    assert found.ip == NEW
    assert any("no longer answers as this router" in step for step in found.steps)


def test_the_inventory_history_is_the_third_step(fakelan: FakeLan) -> None:
    fakelan.add(NEW, MAC)
    found = locate(history=lambda: ["192.168.0.9", NEW])
    assert (found.ip, found.via) == (NEW, "inventory")
    assert fakelan.count("sweep") == 0  # found before the sweep


def test_a_cache_never_overrides_a_mac_mismatch(fakelan: FakeLan) -> None:
    """Another box took the cached address: it is not the router, however the cache reads."""
    fakelan.add(OLD, OTHER)  # somebody else, answering happily
    addresses.remember(MAC, OLD, "host")
    with pytest.raises(NetworkError) as raised:
        locate(deep=False)
    assert "answers as another device" in raised.value.why
    fakelan.add(NEW, MAC)
    found = locate()
    assert found.ip == NEW  # and the right one is found past it


def test_a_corrupt_or_deleted_cache_breaks_nothing(fakelan: FakeLan) -> None:
    fakelan.add(OLD, MAC)
    fakelan.table[OLD] = (MAC, "REACHABLE")
    addresses.remember(MAC, "192.168.0.99", "host")
    addresses.cache_path().write_text("{ not json")
    assert locate().ip == OLD
    addresses.cache_path().unlink()
    assert locate().ip == OLD
    assert addresses.previous([MAC]) is not None


def test_a_missing_router_is_an_error_that_names_every_step(fakelan: FakeLan) -> None:
    with pytest.raises(NetworkError) as raised:
        locate()
    why = raised.value.why
    for step in ("cache:", "neighbour table:", "inventory history:", "subnet sweep:", "discover:"):
        assert step in why
    assert fakelan.count("discover") == 1


def test_a_quick_lookup_never_sweeps_or_discovers(fakelan: FakeLan) -> None:
    with pytest.raises(NetworkError) as raised:
        locate(deep=False)
    assert "sweep" not in raised.value.why
    assert fakelan.count("sweep") == 0 and fakelan.count("discover") == 0


# ── through the commands ─────────────────────────────────────────────────────
@pytest.fixture
def ont(fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch) -> HuaweiFake:
    fake = HuaweiFake()
    fakelan.add(OLD, MAC, fake)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert cli.main(["login", "--host", OLD, "--driver", "huawei_hg8xxx", "--user", "root"]) == 0
    return fake


def test_after_a_dhcp_renew_every_command_still_works(
    ont: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    fakelan.move(MAC, NEW)
    assert cli.main(["status", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["router"]["driver"] == "huawei_hg8xxx"
    assert f"moved {OLD} -> {NEW}" in captured.err
    assert ("transport", NEW) in fakelan.calls
    assert addresses.previous([MAC]).ip == NEW  # type: ignore[union-attr]
    # said once: the next command finds it where the cache says
    assert cli.main(["uptime", "--json"]) == 0
    assert "moved" not in capsys.readouterr().err


def test_deleting_the_cache_between_commands_changes_nothing_the_user_sees(
    ont: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    addresses.cache_path().unlink()
    assert cli.main(["status", "--json"]) == 0
    assert capsys.readouterr().err == ""  # same address: nothing to announce
    assert addresses.cache_path().exists()  # and it is back


def test_the_router_that_left_is_an_error_not_somebody_else(
    ont: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    fakelan.devices[OLD].alive = False
    fakelan.take_over(OLD, OTHER, HuaweiFake())  # a stranger gets the old address
    assert cli.main(["status"]) == 7
    err = capsys.readouterr().err
    assert "could not find router" in err and "answers as another device" in err
    assert not [r for r in fakelan.devices[OLD].transport.sent if r.kind == "login"]  # type: ignore[union-attr]


def test_host_is_a_raw_override_that_teaches_the_cache(
    ont: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    fakelan.move(MAC, NEW)
    assert cli.main(["status", "--host", NEW, "--json"]) == 0  # no lookup: the address is given
    assert fakelan.count("sweep") == 0
    sighting = addresses.previous([MAC])
    assert sighting is not None and (sighting.ip, sighting.via) == (NEW, "host")
    # and the login stored for that MAC is the one used at the new address
    assert json.loads(capsys.readouterr().out)["router"]["driver"] == "huawei_hg8xxx"


def test_the_environment_host_is_the_same_override(
    ont: HuaweiFake, fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    fakelan.move(MAC, NEW)
    monkeypatch.setenv("ROUTER_CLI_HOST", NEW)
    assert cli.main(["status"]) == 0
    assert addresses.previous([MAC]).ip == NEW  # type: ignore[union-attr]


def test_the_credentials_file_never_holds_an_address(ont: HuaweiFake) -> None:
    text = credentials.path().read_text()
    assert OLD not in text and MAC in text
    assert stat.S_IMODE(credentials.path().stat().st_mode) == 0o600
    assert stat.S_IMODE(credentials.path().parent.stat().st_mode) == 0o700


def test_the_inventory_history_finds_a_router_the_table_forgot(
    ont: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    addresses.cache_path().unlink()
    fakelan.move(MAC, NEW)
    fakelan.table.clear()
    with Inventory() as inv:
        inv.record_discovery([Sighting(MAC, NEW)], full_sweep=False)
    target = routers.locate(routers.known_routers()[0])
    assert (target.ip, target.via) == (NEW, "inventory")
    assert fakelan.count("sweep") == 0
