"""One selector names a router: IP, MAC (any of its MACs, any spelling), name (exact, unique
prefix, unique part), driver name or alias, model. A selector that matches more than one is an
error that lists them, never a guess; `--all` runs a command on every stored router."""

from __future__ import annotations

import json

import pytest
from fakelan import FakeLan
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials, routers
from router_cli._errors import MissingTargetError, UsageError
from router_cli.inventory import Inventory, Sighting

ONE_MAC, ONE_RADIO, ONE_IP = "02:00:00:00:01:01", "02:00:00:00:01:02", "192.168.0.51"
TWO_MAC, TWO_IP = "02:00:00:00:02:01", "192.168.0.52"
MESH_MAC, MESH_IP = "02:00:00:00:03:01", "192.168.0.53"


@pytest.fixture
def two_onts(fakelan: FakeLan) -> tuple[HuaweiFake, HuaweiFake]:
    """Two Huawei gateways on the subnet, both with a stored login."""
    first, second = HuaweiFake(), HuaweiFake()
    fakelan.add(ONE_IP, ONE_MAC, first, macs=(ONE_RADIO,))
    fakelan.add(TWO_IP, TWO_MAC, second)
    credentials.store(
        ONE_MAC,
        "huawei_hg8xxx",
        "root",
        "secret",
        name="ont-flat",
        macs=[ONE_RADIO],
        make_default=False,
    )
    credentials.store(TWO_MAC, "huawei_hg8xxx", "root", "secret", name="ont-attic")
    return first, second


def pool() -> list[routers.Router]:
    return routers.known_routers()


@pytest.mark.parametrize(
    "selector",
    [
        "ont-flat",  # exact name
        "ONT-FLAT",  # any case
        "ont-f",  # unique prefix
        "flat",  # unique part
        ONE_MAC,
        ONE_MAC.upper(),
        "02-00-00-00-01-01",
        "020000000101",
        "0200.0000.0101",
        ONE_RADIO,  # any of its MACs
    ],
)
def test_every_kind_of_selector_finds_the_router(
    two_onts: tuple[HuaweiFake, HuaweiFake], selector: str
) -> None:
    assert routers.select(selector, pool()).mac == ONE_MAC


def test_a_driver_name_or_alias_selects_the_one_router_of_that_family(fakelan: FakeLan) -> None:
    credentials.store(ONE_MAC, "huawei_hg8xxx", "root", "p", name="ont")
    credentials.store(MESH_MAC, "miwifi", "admin", "p", name="mesh")
    for text in ("miwifi", "xiaomi"):
        assert routers.select(text, pool()).mac == MESH_MAC
    for text in ("huawei", "hg8145", "HUAWEI_HG8XXX"):
        assert routers.select(text, pool()).mac == ONE_MAC


def test_a_model_selects_a_router_the_inventory_names(fakelan: FakeLan) -> None:
    credentials.store(ONE_MAC, "huawei_hg8xxx", "root", "p", name="ont")
    credentials.store(MESH_MAC, "miwifi", "admin", "p", name="mesh")
    routers.learn(
        ONE_MAC,
        ONE_IP,
        driver="huawei_hg8xxx",
        vendor="Huawei",
        model="EG8145V5-Synthetic",
        firmware="",
        macs=[ONE_MAC],
    )
    assert routers.select("eg8145v5", pool()).mac == ONE_MAC


def test_an_ip_selector_is_a_raw_address_that_finds_the_stored_router(
    two_onts: tuple[HuaweiFake, HuaweiFake],
) -> None:
    target = routers.resolve(None, TWO_IP)
    assert (target.ip, target.mac, target.source) == (TWO_IP, TWO_MAC, "--router")
    assert target.entry is not None and target.entry.name == "ont-attic"


def test_two_routers_matching_one_selector_are_an_error_that_lists_both(
    two_onts: tuple[HuaweiFake, HuaweiFake],
) -> None:
    for selector in ("ont", "ont-", "huawei", "t"):
        with pytest.raises(UsageError) as raised:
            routers.select(selector, pool())
        text = raised.value.why
        for needle in ("ont-flat", ONE_MAC, "ont-attic", TWO_MAC):
            assert needle in text, (selector, needle)
        assert "type more of the name" in raised.value.how


def test_nothing_matching_lists_what_is_known(two_onts: tuple[HuaweiFake, HuaweiFake]) -> None:
    with pytest.raises(MissingTargetError) as raised:
        routers.select("kitchen", pool())
    assert "ont-flat" in raised.value.how and "ont-attic" in raised.value.how


def test_the_command_line_ambiguity_exits_with_the_usage_code_and_changes_nothing(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--router", "ont"]) == 2
    err = capsys.readouterr().err
    assert "matches 2 routers" in err and "ont-flat" in err and "ont-attic" in err
    assert (two_onts[0].logins, two_onts[1].logins) == (0, 0)  # nobody was asked anything
    assert cli.main(["status", "ont"]) == 2  # the positional spelling is the same selector


def test_a_selector_runs_the_command_on_that_router_only(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--router", "ont-flat", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["router"]["driver"] == "huawei_hg8xxx"
    assert (two_onts[0].logins, two_onts[1].logins) == (1, 0)
    assert cli.main(["status", "ont-attic", "--json"]) == 0
    capsys.readouterr()
    assert (two_onts[0].logins, two_onts[1].logins) == (1, 1)


def test_two_selectors_are_refused(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "ont-flat", "--router", "ont-attic"]) == 2
    assert "two router selectors" in capsys.readouterr().err


def test_the_default_router_is_a_mac_or_a_name(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert credentials.default_id() == TWO_MAC  # the last stored one that asked to be default
    data = credentials.load_file()
    data["default"] = "ont-flat"  # a name
    credentials.save_file(data)
    assert credentials.default_id() == ONE_MAC
    assert cli.main(["status", "--json"]) == 0
    capsys.readouterr()
    assert two_onts[0].logins == 1 and two_onts[1].logins == 0
    data["default"] = ONE_RADIO.upper()  # a MAC, any of them
    credentials.save_file(data)
    assert credentials.default_id() == ONE_MAC


def test_a_single_stored_router_is_the_default_without_a_default(fakelan: FakeLan) -> None:
    credentials.store(ONE_MAC, "huawei_hg8xxx", "root", "p")
    data = credentials.load_file()
    data["default"] = ""
    credentials.save_file(data)
    assert credentials.default_id() == ONE_MAC
    credentials.store(TWO_MAC, "huawei_hg8xxx", "root", "p", make_default=False)
    data = credentials.load_file()
    data["default"] = ""
    credentials.save_file(data)
    assert credentials.default_id() == ""  # two and none chosen: the gateway decides


def test_without_a_default_the_gateways_mac_finds_its_login(fakelan: FakeLan) -> None:
    fake = HuaweiFake()
    fakelan.add(ONE_IP, ONE_MAC, fake)
    fakelan.gateway_ip = ONE_IP
    credentials.store(ONE_MAC, "huawei_hg8xxx", "root", "secret")
    credentials.store(TWO_MAC, "huawei_hg8xxx", "root", "p", make_default=False)
    data = credentials.load_file()
    data["default"] = ""
    credentials.save_file(data)
    target = routers.resolve(None, None)
    assert (target.ip, target.source) == (ONE_IP, "gateway")
    assert target.entry is not None and target.entry.mac == ONE_MAC


def test_a_router_in_the_inventory_is_selectable_by_its_name(fakelan: FakeLan) -> None:
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MESH_MAC, MESH_IP, names=[("router-attic", "mdns")])], full_sweep=False
        )
    fakelan.add(MESH_IP, MESH_MAC)
    found = routers.select("router-attic", pool())
    assert found.mac == MESH_MAC and found.entry is None  # known, but no login yet


# ── --all ────────────────────────────────────────────────────────────────────
def test_all_runs_the_command_on_every_stored_router(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--all", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in data["routers"]] == ["ont-flat", "ont-attic"]
    assert {r["ip"] for r in data["routers"]} == {ONE_IP, TWO_IP}
    assert all(r["exit_code"] == 0 and r["result"]["uptime_s"] == 93784 for r in data["routers"])
    assert (two_onts[0].logins, two_onts[1].logins) == (1, 1)
    assert (two_onts[0].logouts, two_onts[1].logouts) == (1, 1)  # each session closed in turn


def test_all_in_text_has_a_section_per_router(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--all"]) == 0
    out = capsys.readouterr().out
    assert f"== ont-flat ({ONE_IP}, huawei_hg8xxx) ==" in out
    assert f"== ont-attic ({TWO_IP}, huawei_hg8xxx) ==" in out


def test_one_router_failing_does_not_stop_the_others_and_sets_the_exit_code(
    two_onts: tuple[HuaweiFake, HuaweiFake], fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.devices[ONE_IP].alive = False
    assert cli.main(["status", "--all", "--json"]) == 7
    data = json.loads(capsys.readouterr().out)
    first, second = data["routers"]
    assert first["exit_code"] == 7 and "could not find" in first["error"]["what"]
    assert second["exit_code"] == 0 and second["result"]["router"]["driver"] == "huawei_hg8xxx"


@pytest.mark.parametrize("command", ["devices", "uptime", "doctor"])
def test_the_other_multi_router_commands_take_all(
    two_onts: tuple[HuaweiFake, HuaweiFake],
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    code = cli.main([command, "--all", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and len(data["routers"]) == 2


def test_all_with_a_selector_is_refused(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--all", "ont-flat"]) == 2
    assert cli.main(["status", "--all", "--host", ONE_IP]) == 2


def test_all_without_a_stored_login_says_to_run_login(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--all"]) == 2
    assert "router login" in capsys.readouterr().err


def test_forget_removes_one_router_by_any_selector(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["forget", ONE_RADIO]) == 0
    assert "forgot ont-flat" in capsys.readouterr().out
    assert [e.name for e in credentials.entries()] == ["ont-attic"]
    assert cli.main(["forget", "ont-attic"]) == 0
    assert credentials.entries() == []


def test_forget_with_an_ambiguous_selector_removes_nothing(
    two_onts: tuple[HuaweiFake, HuaweiFake], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["forget", "ont"]) == 2
    assert len(credentials.entries()) == 2


def test_forget_names_a_stale_entry_by_the_address_it_was_saved_under(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.load_file()
    data["stale"]["192.168.0.1"] = {"driver": "ubee_evw32c", "username": "admin", "password": "x"}
    credentials.save_file(data)
    assert cli.main(["forget", "192.168.0.1"]) == 0
    assert credentials.load_file()["stale"] == {}
