"""The ways an identity layer built on MACs and remembered addresses can still be wrong, each
one shut: a sweep that returns an address nothing answered at, an inventory row that describes
a box which left, a device claiming another router's MAC, a heal that undoes a forget, a
backup readable for a moment, a login sent to another port than the one inspected, a same-family
replacement that inherits an old password, a timer that probes the gateway."""

from __future__ import annotations

import getpass
import json
import os
import stat
import urllib.request
from pathlib import Path

import pytest
from fakelan import FakeLan, MiNode
from huawei_fakes import HuaweiFake

from router_cli import addresses, cli, credentials, credentials_legacy, routers
from router_cli._errors import MissingTargetError, NetworkError, SafetyError
from router_cli.commands import discover
from router_cli.http import _RedirectHandler
from router_cli.inventory import Inventory, Sighting
from router_cli.lan import netinfo, sweep
from router_cli.lan.sweep import Neighbor
from router_cli.lan.world import World

MAC = "02:00:00:00:01:01"
OTHER = "02:00:00:00:02:02"
OLD, NEW = "192.168.0.20", "192.168.0.57"


# ── addresses ────────────────────────────────────────────────────────────────
def test_the_real_sweep_returns_only_hosts_that_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The kernel keeps a STALE entry for the address a router left; nothing answered there."""

    class Net:
        def hosts(self) -> list[str]:
            return [OLD, NEW]

    monkeypatch.setattr(netinfo, "local_net", lambda *a, **k: Net())
    monkeypatch.setattr(sweep, "ping_sweep", lambda hosts, timeout=0: {NEW: 64})
    monkeypatch.setattr(sweep, "poke", lambda hosts: None)
    monkeypatch.setattr(
        World,
        "neighbors",
        lambda self: {
            OLD: Neighbor(OLD, MAC, "STALE"),
            NEW: Neighbor(NEW, MAC, "DELAY"),
            "192.168.0.9": Neighbor("192.168.0.9", OTHER, "REACHABLE"),
        },
    )
    assert World().sweep() == {NEW: MAC, "192.168.0.9": OTHER}  # not the STALE old address


def test_a_swept_address_that_does_not_confirm_is_not_taken(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    fakelan.add(OLD, OTHER)  # a stranger answers at the address the sweep reports
    monkeypatch.setattr(fakelan, "sweep", lambda: {OLD: MAC})
    with pytest.raises(NetworkError) as raised:
        addresses.locate([MAC], label="r")
    assert "did not confirm" in raised.value.why


def test_one_mac_at_several_addresses_is_not_guessed(fakelan: FakeLan) -> None:
    """A proxy-ARP relay answers for the boxes behind it with its own MAC."""
    fakelan.add(OLD, MAC)
    fakelan.add(NEW, MAC)
    fakelan.table[OLD] = (MAC, "REACHABLE")
    fakelan.table[NEW] = (MAC, "REACHABLE")
    with pytest.raises(NetworkError) as raised:
        addresses.locate([MAC], label="r", deep=False)
    assert "listed at 2 addresses; not guessing" in raised.value.why


def test_a_mac_selector_whose_address_now_answers_as_another_box_is_refused(
    fakelan: FakeLan,
) -> None:
    fakelan.add(OLD, OTHER)
    fakelan.table[OLD] = (MAC, "STALE")  # the table remembers MAC there; OTHER answers now
    with pytest.raises(MissingTargetError):
        routers.resolve(None, MAC)


# ── credentials ──────────────────────────────────────────────────────────────
def test_a_device_cannot_take_another_routers_login_by_reporting_its_mac() -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "gateway-pw", name="gw")
    credentials.store(
        OTHER, "miwifi", "admin", "node-pw", name="node", macs=[MAC], make_default=False
    )
    gw = credentials.entry(MAC)
    assert gw is not None and gw.password == "gateway-pw" and gw.name == "gw"
    node = credentials.entry(OTHER)
    assert node is not None and node.macs == (OTHER,)  # the claimed MAC was not taken
    assert credentials.default_id() == MAC


def test_a_login_through_the_command_warns_about_a_reported_mac_that_is_not_its_own(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "gateway-pw", name="gw")
    node = MiNode("192.168.0.20", OTHER)
    node.mac = MAC  # it reports the gateway's MAC as its LAN MAC
    fakelan.add("192.168.0.20", OTHER, node)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert cli.main(["login", "--host", "192.168.0.20", "--driver", "miwifi"]) == 0
    assert "belongs to another stored router" in capsys.readouterr().err
    assert credentials.entry(MAC).password == "gateway-pw"  # type: ignore[union-attr]
    assert credentials.entry(OTHER).macs == (OTHER,)  # type: ignore[union-attr]


def test_an_access_point_is_never_the_default_by_being_the_only_router() -> None:
    credentials.store(OTHER, "miwifi", "admin", "p", name="node", make_default=False)
    assert credentials.default_id() == ""
    credentials.store(MAC, "huawei_hg8xxx", "root", "p", name="gw", make_default=False)
    data = credentials.load_file()
    assert data["default"] == ""  # storing a router no longer promotes it by itself


def test_a_hand_written_key_in_another_spelling_is_the_same_router(tmp_path: Path) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "routers": {
                    MAC.upper(): {"driver": "huawei_hg8xxx", "username": "root", "password": "x"}
                }
            }
        )
    )  # no "version": a hand-written file keyed by MACs is version 2
    path.chmod(0o600)
    assert credentials.entry(MAC) is not None
    assert credentials.load_file()["routers"].keys() == {MAC}
    assert credentials.remove(MAC) == ["file"]
    assert credentials.entries() == []


def test_an_entry_without_a_usable_mac_is_ignored_not_a_crash() -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "routers": {"not-a-mac": {"driver": "miwifi", "username": "admin"}},
            }
        )
    )
    path.chmod(0o600)
    assert credentials.entries() == []


def test_the_backup_is_private_from_its_first_byte(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"routers": {"192.168.0.99": {"driver": "miwifi", "password": "p"}}})
    )
    path.chmod(0o600)
    old_umask = os.umask(0o022)  # the usual one: a copy would start world-readable
    try:
        credentials.load_file()
    finally:
        os.umask(old_umask)
    backup = path.with_name("credentials.json.v1.bak")
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert json.loads(backup.read_text())["routers"]["192.168.0.99"]["password"] == "p"


def test_a_forget_during_a_heal_is_not_undone(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = {
        "192.168.0.97": {"driver": "miwifi", "username": "admin", "password": "one"},
        "192.168.0.98": {"driver": "miwifi", "username": "admin", "password": "two"},
    }
    path.write_text(json.dumps({"routers": rows, "default": "192.168.0.97"}))
    path.chmod(0o600)
    credentials.load_file()  # migration: both pending
    fakelan.add("192.168.0.98", "02:00:00:00:09:98", MiNode("192.168.0.98", "02:00:00:00:09:98"))
    real = credentials_legacy._inspect

    def slow(host: str, saved: str) -> tuple[str, str, tuple[str, str] | None, str]:
        answer = real(host, saved)
        if host == "192.168.0.98":  # while the probes run, the user forgets the other entry
            assert credentials.remove("192.168.0.97") == ["file"]
        return answer

    monkeypatch.setattr(credentials_legacy, "_inspect", slow)
    assert credentials_legacy.heal() is True
    data = credentials.load_file()
    assert "192.168.0.97" not in data["pending"]  # forgotten stays forgotten
    assert list(data["routers"]) == ["02:00:00:00:09:98"]


def test_a_pending_address_that_answers_but_cannot_be_verified_is_not_reprobed_every_time(
    fakelan: FakeLan,
) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": {OLD: {"driver": "miwifi", "password": "p"}}}))
    path.chmod(0o600)
    fakelan.add(OLD, "02:00:00:00:04:40")  # answers ARP, has no web server
    credentials.load_file()
    asked = fakelan.count("transport")
    for _ in range(3):
        routers._HEALED.clear()
        routers.stored()
    assert fakelan.count("transport") == asked + 1  # one retry, then it waits its five minutes


def test_a_same_family_replacement_does_not_inherit_the_old_password(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    """The inventory last saw ANOTHER box at that address: the saved login is not bound."""
    with Inventory() as inv:
        inv.record_discovery([Sighting("02:00:00:00:07:07", "192.168.0.1")], full_sweep=False)
    fakelan.add("192.168.0.1", MAC, HuaweiFake())  # a different Huawei answers now
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "routers": {
                    "192.168.0.1": {"driver": "huawei_hg8xxx", "username": "root", "password": "x"}
                }
            }
        )
    )
    path.chmod(0o600)
    data = credentials.load_file()
    assert (
        data["routers"] == {}
        and "inventory last saw another device" in data["stale"]["192.168.0.1"]["reason"]
    )
    assert credentials.entry(MAC) is None


def test_the_same_box_under_another_interface_mac_is_not_a_replacement(fakelan: FakeLan) -> None:
    with Inventory() as inv:  # the inventory knows the gateway's radio MAC at that address
        inv.record_discovery([Sighting("02:00:00:00:01:0f", "192.168.0.1")], full_sweep=False)
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "routers": {
                    "192.168.0.1": {"driver": "huawei_hg8xxx", "username": "root", "password": "x"}
                }
            }
        )
    )
    path.chmod(0o600)
    assert list(credentials.load_file()["routers"]) == [MAC]


# ── nothing is probed by the background timer or a local-only check ─────────
def _v1_file() -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": {OLD: {"driver": "miwifi", "password": "p"}}}))
    path.chmod(0o600)


def test_the_timer_does_not_migrate_or_probe(fakelan: FakeLan) -> None:
    _v1_file()
    fakelan.add(OLD, MAC, MiNode(OLD, MAC))
    assert discover._miwifi_hosts() == []
    assert fakelan.calls == []  # not an ARP probe, not a GET
    assert json.loads(credentials.path().read_text()).get("version") is None  # still version 1


def test_doctor_no_router_sends_nothing(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    _v1_file()
    fakelan.add(OLD, MAC, MiNode(OLD, MAC))
    assert cli.main(["doctor", "--no-router", "--json"]) == 0
    capsys.readouterr()
    assert fakelan.calls == []
    assert json.loads(credentials.path().read_text()).get("version") is None


# ── login ────────────────────────────────────────────────────────────────────
def test_the_login_goes_to_the_endpoint_that_was_inspected(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert cli.main(["login", "--host", "http://192.168.0.1:8080", "--driver", "huawei"]) == 0
    assert set(fakelan.bases) == {"http://192.168.0.1:8080"}  # never a rebuilt http://ip


def test_no_password_is_asked_for_a_router_whose_mac_cannot_be_learned(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = HuaweiFake()
    fakelan.add("192.168.100.1", MAC, fake, arp=False)  # a router behind a router
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", lambda prompt: asked.append(prompt) or "secret")
    assert cli.main(["login", "--host", "192.168.100.1", "--driver", "huawei"]) == 2
    assert "cannot tell the MAC address of 192.168.100.1" in capsys.readouterr().err
    assert asked == [] and fake.logins == 0 and fake.token_requests == 0
    assert credentials.entries() == []


def test_an_inventory_row_for_a_box_that_left_is_not_offered_for_login(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The inventory says MAC at .57 (and it looks like a router); another box holds it now."""
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MAC, NEW, names=[("router-attic", "mdns")])], full_sweep=False
        )
    fakelan.add(NEW, OTHER, HuaweiFake())
    assert cli.main(["login", "--list", "--json"]) == 5  # nothing real to offer
    assert "no router found" in capsys.readouterr().err


def test_an_ambiguous_name_is_not_a_group_for_login(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for n, ip in ((1, "192.168.0.51"), (2, "192.168.0.52")):
        mac = f"02:00:00:00:0{n}:01"
        fakelan.add(ip, mac, HuaweiFake())
        credentials.store(mac, "huawei_hg8xxx", "root", "p", name=f"garage-{n}", make_default=False)
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", lambda prompt: asked.append(prompt) or "p")
    assert cli.main(["login", "garage"]) == 2
    assert "matches 2 routers" in capsys.readouterr().err and asked == []
    assert cli.main(["login", "huawei", "--name", "x"]) == 2  # a name for two routers
    assert "--name with 2 routers" in capsys.readouterr().err


def test_a_stored_router_that_is_off_does_not_fail_every_login(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    fakelan.gateway_ip = "192.168.0.1"
    credentials.store(
        "02:00:00:00:09:09", "openwrt", "root", "p", name="shed-ap", make_default=False
    )
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert cli.main(["login"]) == 0
    captured = capsys.readouterr()
    assert "skipped: shed-ap: stored login, not on the LAN now; no login was sent" in captured.out
    assert "summary: 1 stored, 1 not on the LAN." in captured.out


def test_the_sharing_question_does_not_break_json_output(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import builtins

    one, two = (
        MiNode("192.168.0.20", "02:00:00:00:02:20", "pw"),
        MiNode("192.168.0.21", "02:00:00:00:02:21", "pw"),
    )
    fakelan.add("192.168.0.20", "02:00:00:00:02:20", one)
    fakelan.add("192.168.0.21", "02:00:00:00:02:21", two)
    with Inventory() as inv:
        for mac, ip in (
            ("02:00:00:00:02:20", "192.168.0.20"),
            ("02:00:00:00:02:21", "192.168.0.21"),
        ):
            inv.record_discovery([Sighting(mac, ip)], full_sweep=False)
            inv.save_scan(
                mac,
                ip,
                [80],
                [{"port": 80, "scheme": "http", "reachable": True}],
                "2026-12-20T10:00:00+00:00",
            )
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "pw")
    monkeypatch.setattr(builtins, "input", lambda prompt="": "y")
    assert cli.main(["login", "miwifi", "--json"]) == 0
    out, err = capsys.readouterr()
    assert len(json.loads(out)["routers"]) == 2  # stdout is one JSON document
    assert "also try this password on" in err


# ── commands ─────────────────────────────────────────────────────────────────
def test_all_keeps_the_wrong_driver_diagnosis(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    credentials.store(
        MAC, "ubee_evw32c", "admin", "p", name="gw"
    )  # the entry names the wrong family
    assert cli.main(["status", "--all", "--json"]) == 10
    (row,) = json.loads(capsys.readouterr().out)["routers"]
    assert (
        "is a Huawei" in row["error"]["what"]
        and "router login --driver huawei_hg8xxx" in row["error"]["how"]
    )


def test_a_recovered_default_is_the_router_the_first_command_uses(
    fakelan: FakeLan,
) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fakelan.add("192.168.0.2", "02:00:00:00:00:b2", HuaweiFake())
    rows = {
        "192.168.0.1": {"driver": "huawei_hg8xxx", "username": "root", "password": "a"},
        "192.168.0.2": {"driver": "huawei_hg8xxx", "username": "root", "password": "b"},
    }
    path.write_text(json.dumps({"routers": rows, "default": "192.168.0.1"}))
    path.chmod(0o600)
    credentials.load_file()  # 192.168.0.1 is silent: pending (and the default); .2 is bound
    fakelan.add("192.168.0.1", "02:00:00:00:00:b1", HuaweiFake())  # it is back
    routers._HEALED.clear()
    target = routers.resolve(None, None)
    assert target.ip == "192.168.0.1"  # the default, healed before it was chosen


# ── mesh ─────────────────────────────────────────────────────────────────────
def test_a_silent_stored_xiaomi_node_is_still_a_row(
    fakelan: FakeLan,
) -> None:
    from router_cli.mesh.known import known_mesh_nodes

    credentials.store(OTHER, "miwifi", "admin", "p", name="node", make_default=False)
    addresses.remember(OTHER, "192.168.0.31", "host")
    nodes = known_mesh_nodes().nodes  # nothing answers: it is a row, not a vanished node
    assert [(n.ip, n.basis) for n in nodes] == [("192.168.0.31", "credentials")]


# ── http ─────────────────────────────────────────────────────────────────────
def test_a_host_cannot_redirect_a_probe_to_another_hosts_logout_page() -> None:
    handler = _RedirectHandler()
    request = urllib.request.Request("http://192.168.0.77/")
    with pytest.raises(SafetyError):
        handler.redirect_request(request, None, 302, "Found", {}, "http://192.168.0.1/logout.asp")
    followed = handler.redirect_request(
        request, None, 302, "Found", {}, "http://192.168.0.78/index.html"
    )
    assert followed is not None  # another host, a harmless page: as before


# ── the second round ─────────────────────────────────────────────────────────
def test_an_inventory_grouping_authorises_nothing(fakelan: FakeLan) -> None:
    """Two devices grouped in the inventory are one device to look at; the login is the one
    stored for the MAC that answers, not for whatever the group contains."""
    credentials.store(MAC, "huawei_hg8xxx", "root", "gateway-pw", name="gw")
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MAC, "192.168.0.1"), Sighting(OTHER, "192.168.0.2")], full_sweep=False
        )
        inv.save_fact(OTHER, "ha", {"macs": [MAC, OTHER], "name": "x"})
    fakelan.add("192.168.0.2", OTHER, HuaweiFake())
    target = routers.raw_target("192.168.0.2", "--host")
    assert target.mac == OTHER and target.entry is None  # no borrowed login


def test_an_inventory_group_never_extends_a_stored_routers_identity(fakelan: FakeLan) -> None:
    """HA / the inventory groups the gateway A with another device B. B answering at an address
    must not be found as A, and A's cache entry must not be pointed at B."""
    credentials.store(MAC, "huawei_hg8xxx", "root", "gateway-pw", name="gw")
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MAC, "192.168.0.1"), Sighting(OTHER, "192.168.0.2")], full_sweep=False
        )
        inv.save_fact(OTHER, "ha", {"macs": [MAC, OTHER], "name": "x"})
        grouped = {d["mac"]: d for d in inv.devices("all")}
    assert any(i["mac"] == MAC for d in grouped.values() for i in d["interfaces"])  # grouped
    fakelan.add("192.168.0.2", OTHER, HuaweiFake())
    fakelan.table["192.168.0.2"] = (OTHER, "REACHABLE")  # only B is on the LAN
    (router,) = [r for r in routers.known_routers() if r.mac == MAC]
    assert router.macs == (MAC,)
    with pytest.raises(NetworkError):
        routers.locate(router)
    assert addresses.previous([MAC, OTHER]) is None  # nothing was cached for either
    assert cli.main(["status", "--router", "gw"]) == 7  # not run against B with A's login
    assert not fakelan.devices["192.168.0.2"].transport.sent  # type: ignore[union-attr]


def test_a_password_goes_only_to_the_routers_the_user_agreed_to(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import builtins

    macs = {n: f"02:00:00:00:02:2{n}" for n in (0, 1, 2)}
    nodes = {n: MiNode(f"192.168.0.2{n}", macs[n], "pw" if n != 1 else "own-pw") for n in macs}
    with Inventory() as inv:
        for n, node in nodes.items():
            fakelan.add(f"192.168.0.2{n}", macs[n], node)
            inv.record_discovery([Sighting(macs[n], f"192.168.0.2{n}")], full_sweep=False)
            inv.save_scan(
                macs[n],
                f"192.168.0.2{n}",
                [80],
                [{"port": 80, "scheme": "http", "reachable": True}],
                "2026-12-20T10:00:00+00:00",
            )
    # node 1 already has a stored login that no longer works: it was not named in the question
    credentials.store(macs[1], "miwifi", "admin", "old", name="n1", make_default=False)
    asked: list[str] = []

    def typed(prompt: str) -> str:
        asked.append(prompt)
        return "pw" if "192.168.0.20 " in prompt else "own-pw"

    answers = iter(["y", "n"])
    monkeypatch.setattr(getpass, "getpass", typed)
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    assert cli.main(["login", "miwifi", "--check"]) == 0
    assert nodes[2].logins == 1  # the approved one took the shared password
    assert nodes[1].logins == 2  # the stored one failed; it asked for ITS password, not the shared
    assert sum("192.168.0.21" in a for a in asked) == 1


def test_the_final_name_is_reported(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert (
        cli.main(
            ["login", "--host", "192.168.0.1", "--driver", "huawei", "--name", "attic", "--json"]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["name"] == "attic"


def _v1_huawei_entry() -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"routers": {"192.168.0.1": {"driver": "huawei_hg8xxx", "password": "x"}}})
    )
    path.chmod(0o600)


def test_stale_is_decided_by_the_most_recent_sighting_only(fakelan: FakeLan) -> None:
    """Another box was the LAST one seen at the address: the saved login is its predecessor's."""
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MAC, "192.168.0.1")], at="2026-10-01T10:00:00+00:00", full_sweep=False
        )
        inv.record_discovery(
            [Sighting("02:00:00:00:07:07", "192.168.0.1")],
            at="2026-12-01T10:00:00+00:00",
            full_sweep=False,
        )
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    _v1_huawei_entry()
    data = credentials.load_file()
    assert data["routers"] == {} and "192.168.0.1" in data["stale"]


def test_a_box_that_held_the_address_long_ago_does_not_discard_the_login(
    fakelan: FakeLan,
) -> None:
    """Another box held the address earlier, this one is the latest: not stale (it is kept and
    never used, but it is `pending`, never discarded as the previous device's)."""
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting("02:00:00:00:07:07", "192.168.0.1")],
            at="2026-09-01T10:00:00+00:00",
            full_sweep=False,
        )
        inv.record_discovery(
            [Sighting(MAC, "192.168.0.1")], at="2026-12-01T10:00:00+00:00", full_sweep=False
        )
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    _v1_huawei_entry()
    data = credentials.load_file()
    assert data["stale"] == {} and data["routers"] == {}
    assert "not clear whose login" in data["pending"]["192.168.0.1"]["reason"]
    assert data["pending"]["192.168.0.1"]["password"] == "x"
    # ambiguity does not heal: with the inventory gone the retry must not bind it to this box
    Path(os.environ["ROUTER_CLI_DB"]).unlink()
    routers._HEALED.clear()
    assert routers.stored() == []
    assert "192.168.0.1" in credentials.load_file()["pending"]


def test_a_clean_history_binds_the_login(fakelan: FakeLan) -> None:
    with Inventory() as inv:
        inv.record_discovery(
            [Sighting(MAC, "192.168.0.1")], at="2026-12-01T10:00:00+00:00", full_sweep=False
        )
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    _v1_huawei_entry()
    assert list(credentials.load_file()["routers"]) == [MAC]


def test_a_legacy_keyring_item_under_a_driver_alias_follows_the_entry(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault: dict[str, str] = {credentials.key_for("xiaomi", OLD, "admin"): "from-keyring"}

    class Vault:
        name = "test-vault"

        def available(self) -> bool:
            return True

        def get(self, key: str) -> str | None:
            return vault.get(key)

        def set(self, key: str, secret: str) -> None:
            vault[key] = secret

        def delete(self, key: str) -> bool:
            return vault.pop(key, None) is not None

    monkeypatch.setattr(credentials, "keyring_stores", lambda: [Vault()])
    fakelan.add(OLD, MAC, MiNode(OLD, MAC))
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": {OLD: {"driver": "xiaomi", "username": "admin"}}}))
    path.chmod(0o600)
    credentials.load_file()
    # the record names the canonical driver, and the secret is where lookup will look
    assert credentials.entry(MAC).driver == "miwifi"  # type: ignore[union-attr]
    assert credentials.password_for(MAC, "miwifi", "admin") == "from-keyring"
    assert credentials.key_for("xiaomi", OLD, "admin") not in vault  # cleaned up after the save


def test_forget_is_local_and_knows_models(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": {OLD: {"driver": "miwifi", "password": "p"}}}))
    path.chmod(0o600)
    fakelan.add(OLD, MAC, MiNode(OLD, MAC))
    assert cli.main(["forget", OLD]) == 0  # a legacy file: no migration probe before deleting
    assert fakelan.calls == []
    assert credentials.entries(("ok", "pending", "stale")) == []


def test_forget_resolves_a_model_the_inventory_knows(fakelan: FakeLan) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "p", name="gw")
    routers.learn(
        MAC,
        "192.168.0.1",
        driver="huawei_hg8xxx",
        vendor="Huawei",
        model="EG8145-Synth",
        firmware="",
        macs=[MAC],
    )
    assert cli.main(["forget", "eg8145"]) == 0
    assert credentials.entries() == []
    assert fakelan.calls == []


def test_an_unreadable_cache_timestamp_is_refreshed_not_a_crash() -> None:
    addresses.cache_path().parent.mkdir(parents=True, exist_ok=True)
    addresses.cache_path().write_text(
        json.dumps(
            {"addresses": {MAC: {"ip": OLD, "seen_at": "2026-12-20T10:00:00", "via": "host"}}}
        )
    )
    addresses.remember(MAC, OLD, "host")  # same address, a naive timestamp: no TypeError
    assert addresses.previous([MAC]).seen_at.endswith("+00:00")  # type: ignore[union-attr]


def test_doctor_all_with_no_router_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["doctor", "--all", "--no-router"]) == 2


def test_two_writers_of_the_address_cache_keep_both_sightings() -> None:
    import threading

    barrier = threading.Barrier(2)
    names = [f"02:00:00:00:0a:{n:02x}" for n in range(40)]

    def write(chunk: list[str]) -> None:
        barrier.wait()
        for mac in chunk:
            addresses.remember(mac, f"192.168.0.{int(mac[-2:], 16) + 10}", "host")

    threads = [threading.Thread(target=write, args=(names[i::2],)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert set(addresses.load()) == set(names)  # no lost update
    assert not [p for p in addresses.cache_path().parent.iterdir() if p.name.endswith(".tmp")]


def test_doctor_with_an_ambiguous_selector_exits_2_and_lists_the_candidates(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    for n in (1, 2):
        credentials.store(
            f"02:00:00:00:0{n}:01",
            "huawei_hg8xxx",
            "root",
            "p",
            name=f"garage-{n}",
            make_default=False,
        )
    assert cli.main(["doctor", "garage", "--json"]) == 2
    out = json.loads(capsys.readouterr().out)
    (row,) = [c for c in out["checks"] if c["check"] == "address"]
    assert "garage-1" in row["detail"] and "garage-2" in row["detail"]


def test_forget_by_an_address_that_several_logins_claim_lists_and_refuses(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    for n in (1, 2):
        mac = f"02:00:00:00:0{n}:01"
        credentials.store(mac, "huawei_hg8xxx", "root", "p", name=f"ont-{n}", make_default=False)
        addresses.remember(mac, "192.168.0.9", "host")  # both were last seen at the address
    assert cli.main(["forget", "192.168.0.9"]) == 2
    err = capsys.readouterr().err
    assert "matches 2 stored logins" in err and "ont-1" in err and "ont-2" in err
    assert len(credentials.entries()) == 2  # nothing was removed


def test_forget_by_address_removes_the_parked_entry_not_the_working_login(
    fakelan: FakeLan,
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "new", name="ont", make_default=False)
    addresses.remember(MAC, "192.168.0.1", "host")  # the replacement was logged into there
    data = credentials.load_file()
    data["stale"]["192.168.0.1"] = {"driver": "huawei_hg8xxx", "username": "root", "password": "x"}
    credentials.save_file(data)
    assert cli.main(["forget", "192.168.0.1"]) == 0
    assert credentials.load_file()["stale"] == {}
    assert credentials.entry(MAC) is not None  # the working login survives


def test_the_address_cache_is_created_in_a_fresh_cache_directory() -> None:
    assert not addresses.cache_path().parent.exists()
    addresses.remember(MAC, OLD, "host")
    assert addresses.previous([MAC]).ip == OLD  # type: ignore[union-attr]


# ── the endpoint a login succeeded on is remembered ──────────────────────────
HTTPS = "https://192.168.0.1:8443"


@pytest.fixture
def https_router(fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch) -> HuaweiFake:
    fake = HuaweiFake()
    fake.base_url = HTTPS
    fakelan.add("192.168.0.1", MAC, fake)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "secret")
    assert cli.main(["login", "--host", HTTPS, "--driver", "huawei"]) == 0
    fakelan.bases.clear()
    return fake


def test_login_stores_the_scheme_and_port_and_never_an_address(https_router: HuaweiFake) -> None:
    entry = credentials.entry(MAC)
    assert entry is not None and (entry.scheme, entry.port) == ("https", 8443)
    text = credentials.path().read_text()
    assert '"scheme": "https"' in text and "192.168.0.1" not in text


def test_every_later_command_uses_the_stored_endpoint(
    https_router: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    for argv in (
        ["status"],
        ["status", "--router", MAC],
        ["status", "--host", "192.168.0.1"],
        ["uptime"],
        ["doctor", "--json"],
    ):
        assert cli.main([*argv, "--json"] if argv[0] != "doctor" else argv) == 0, argv
        capsys.readouterr()
    assert fakelan.bases and set(fakelan.bases) == {HTTPS}  # not one plain-http base


def test_the_endpoint_follows_the_router_to_its_new_address(
    https_router: HuaweiFake, fakelan: FakeLan
) -> None:
    fakelan.move(MAC, NEW)
    assert cli.main(["status", "--json"]) == 0
    assert set(fakelan.bases) == {f"https://{NEW}:8443"}


def test_a_stored_https_router_that_does_not_answer_is_refused_not_downgraded(
    https_router: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.down_bases.add(HTTPS)
    before = (https_router.logins, len(https_router.sent), len(https_router.gets))
    assert cli.main(["status"]) == 7
    err = capsys.readouterr().err
    assert f"{HTTPS} did not answer" in err and "does not fall back to plain http" in err
    assert not [b for b in fakelan.bases if b.startswith("http://")]
    assert (https_router.logins, len(https_router.sent), len(https_router.gets)) == before
    assert cli.main(["status", "--all"]) == 7  # nor through --all
    assert not [b for b in fakelan.bases if b.startswith("http://")]


def test_an_explicit_http_scheme_is_the_users_choice_only_with_allow_downgrade(
    https_router: HuaweiFake, fakelan: FakeLan
) -> None:
    """A typed http:// does not beat the stored https pin by itself (the password would go in
    the clear: ``test_password_handling.py``); with the loud opt-in it is the user's choice."""
    before = https_router.logins  # the fixture's own login
    assert cli.main(["status", "--host", "http://192.168.0.1", "--json"]) == 2
    assert https_router.logins == before
    assert cli.main(["status", "--host", "http://192.168.0.1", "--allow-downgrade", "--json"]) == 0
    assert fakelan.bases == ["http://192.168.0.1"]


def test_a_relogin_without_an_endpoint_keeps_the_stored_one(https_router: HuaweiFake) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "new-pw")  # e.g. a password change
    entry = credentials.entry(MAC)
    assert entry is not None and (entry.scheme, entry.port) == ("https", 8443)


class _AtBase:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url


def test_a_mesh_probe_sends_a_stored_login_only_where_it_was_made(fakelan: FakeLan) -> None:
    from router_cli.drivers.miwifi import _stored_credentials

    fakelan.add(OLD, MAC)

    credentials.store(MAC, "miwifi", "admin", "pw", scheme="https")
    addresses.remember(MAC, OLD, "host")
    assert _stored_credentials(OLD, _AtBase(f"http://{OLD}")) is None  # not over a weaker scheme
    assert _stored_credentials(OLD, _AtBase(f"https://{OLD}")) == ("admin", "pw")  # an upgrade
    assert _stored_credentials(OLD, _AtBase("https://192.168.0.99")) is None  # another box
    credentials.store(MAC, "miwifi", "admin", "pw", scheme="http", port=8080)
    assert _stored_credentials(OLD, _AtBase(f"http://{OLD}")) is None  # not another service
    assert _stored_credentials(OLD, _AtBase(f"http://{OLD}:8080")) == ("admin", "pw")


def test_a_port_only_host_keeps_the_stored_scheme(
    https_router: HuaweiFake, fakelan: FakeLan
) -> None:
    assert cli.main(["status", "--host", "192.168.0.1:9443", "--json"]) == 0
    assert fakelan.bases == ["https://192.168.0.1:9443"]  # never http on a bare port


def test_a_failure_after_a_pinned_router_answered_is_not_rewritten_as_a_downgrade_refusal(
    https_router: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    https_router.overrides["/html/ssmp/deviceinfo/deviceinfo.asp"] = NetworkError(
        what="could not reach the page", why="reset by peer", how=""
    )
    assert cli.main(["status"]) == 7
    err = capsys.readouterr().err
    assert "could not reach the page" in err and "fall back" not in err


def test_the_gateway_candidate_is_stored_under_the_mac_verified_at_its_address(
    fakelan: FakeLan,
) -> None:
    with Inventory() as inv:  # the inventory groups the live gateway MAC with B, listed first
        inv.record_discovery(
            [
                Sighting(OTHER, "192.168.0.2", names=[("router-group", "mdns")]),
                Sighting(MAC, "192.168.0.1"),
            ],
            full_sweep=False,
        )
        inv.save_fact(OTHER, "ha", {"macs": [OTHER, MAC], "name": "x"})
    fakelan.add("192.168.0.2", OTHER)  # the group's primary answers at its own address
    fakelan.add("192.168.0.1", MAC, HuaweiFake())
    fakelan.gateway_ip = "192.168.0.1"
    found = routers.candidates(probe=False)
    gateway = next(c for c in found if "default gateway" in c.why)
    assert (gateway.router.mac, gateway.ip) == (MAC, "192.168.0.1")  # not OTHER at the gateway


def test_a_pinned_https_router_that_never_answers_is_refused_on_its_first_request(
    https_router: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real transport builds nothing until its first request, so that is where it fails."""

    def dead(*_: object) -> str:
        raise NetworkError(what="could not reach", why="connection refused", how="")

    https_router.get = dead  # type: ignore[method-assign]
    https_router.send = dead  # type: ignore[method-assign]
    assert cli.main(["status"]) == 7
    err = capsys.readouterr().err
    assert "does not fall back to plain http" in err and f"{HTTPS} did not answer" in err
    assert not [b for b in fakelan.bases if b.startswith("http://")]


def test_a_bad_port_is_a_usage_error_before_anything_is_probed(
    https_router: HuaweiFake, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.calls.clear()
    for bad in ("192.168.0.1:nope", "192.168.0.1:0", "192.168.0.1:99999"):
        assert cli.main(["status", "--host", bad]) == 2, bad
    assert fakelan.calls == []
