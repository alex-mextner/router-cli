"""`router login` with no argument: every router on the (fake) LAN — stored, classified by netprint,
the gateway, or recognised by a GET-only driver probe — listed, logged into one by one with a
verified login before anything is stored, and narrowed by a selector."""

from __future__ import annotations

import builtins
import getpass
import io
import json

import pytest
from fakelan import FakeLan, MiNode
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials, routers
from router_cli.inventory import Inventory, Sighting, now_iso
from router_cli.models import RouterInfo

GATEWAY, H_MAC = "192.168.0.1", "02:00:00:00:01:01"
NODE_1, M1_MAC = "192.168.0.20", "02:00:00:00:02:20"
NODE_2, M2_MAC = "192.168.0.21", "02:00:00:00:02:21"
ATTIC, A_MAC = "192.168.0.30", "02:00:00:00:03:30"


class Prompts:
    """getpass: answers by the address in the prompt; an address nobody expected fails."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        for ip, password in self.answers.items():
            if f"@{ip} " in prompt:
                return password
        raise AssertionError(f"unexpected prompt: {prompt}")


class World:
    def __init__(self, lan: FakeLan) -> None:
        self.lan = lan
        self.huawei = HuaweiFake()
        self.m1 = MiNode(NODE_1, M1_MAC, "mesh-pw", name="Synth Mesh One")
        self.m2 = MiNode(NODE_2, M2_MAC, "other-pw", name="Synth Mesh Two")
        lan.add(GATEWAY, H_MAC, self.huawei)
        lan.add(NODE_1, M1_MAC, self.m1)
        lan.add(NODE_2, M2_MAC, self.m2)
        lan.add(ATTIC, A_MAC)  # answers ARP; netprint says router, but no driver speaks to it
        lan.gateway_ip = GATEWAY
        at = now_iso()
        with Inventory() as inv:
            inv.record_discovery(
                [
                    Sighting(H_MAC, GATEWAY),
                    Sighting(M1_MAC, NODE_1),
                    Sighting(M2_MAC, NODE_2),
                    Sighting(A_MAC, ATTIC, names=[("router-attic", "mdns")]),
                ],
                at=at,
            )
            # the Xiaomi nodes are known only as web hosts the scan found: the driver probe
            # is what makes them routers
            for mac, ip in ((M1_MAC, NODE_1), (M2_MAC, NODE_2)):
                inv.save_scan(
                    mac, ip, [80], [{"port": 80, "scheme": "http", "reachable": True}], at
                )


@pytest.fixture
def world(fakelan: FakeLan) -> World:
    return World(fakelan)


@pytest.fixture
def prompts(monkeypatch: pytest.MonkeyPatch) -> Prompts:
    answers = Prompts({GATEWAY: "secret", NODE_1: "mesh-pw", NODE_2: "other-pw"})
    monkeypatch.setattr(getpass, "getpass", answers)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "n")
    return answers


def table_rows(out: str) -> dict[str, list[str]]:
    lines = [line for line in out.splitlines() if line.strip()]
    return {line.split()[0]: line.split() for line in lines[1:] if not line.endswith("router(s)")}


# ── --list ───────────────────────────────────────────────────────────────────
def test_list_shows_every_router_the_lan_offers_and_logs_into_none(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--list", "--json"]) == 0
    rows = {r["ip"]: r for r in json.loads(capsys.readouterr().out)["routers"]}
    assert set(rows) == {GATEWAY, NODE_1, NODE_2, ATTIC}
    assert (
        rows[GATEWAY]["driver"] == "huawei_hg8xxx"
        and "default gateway" in rows[GATEWAY]["found_by"]
    )
    assert rows[NODE_1]["driver"] == "miwifi" and "driver probe" in rows[NODE_1]["found_by"]
    assert rows[ATTIC]["driver"] == ""  # netprint says router; no driver
    assert {r["login"] for r in rows.values()} == {"none"}
    assert (world.huawei.logins, world.m1.logins, world.m2.logins) == (0, 0, 0)
    assert credentials.entries() == []


def test_the_gateway_name_comes_from_what_answers_not_a_stale_inventory_router(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    """The old Ubee's polled model sat in the inventory's global router.* keys and was shown
    for the Huawei gateway that replaced it, mixing the old name into `router login`."""
    old = RouterInfo(
        driver="ubee_evw32c",
        host=GATEWAY,
        model="EVW32C-0N",
        vendor="Ubee Interactive Corp.",
        firmware="2.4.1015-SIP",
    )
    with Inventory() as inv:
        inv.record_poll(old, [], None, at="2026-10-07T19:16:44+00:00")
    assert cli.main(["login", "--list", "--json"]) == 0
    out = capsys.readouterr().out
    rows = {r["ip"]: r for r in json.loads(out)["routers"]}
    assert rows[GATEWAY]["name"] == "HG8145X6-6Te"
    assert "EVW32C" not in out and "ubee" not in out.lower()


def test_list_text_says_what_netprint_says_about_a_router_without_a_driver(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--list"]) == 0
    out = capsys.readouterr().out
    assert "no driver (netprint says:" in out
    for header in ("name", "mac", "address", "driver", "login"):
        assert header in out.splitlines()[0]
    assert "4 router(s)" in out


def test_list_sends_no_login_even_with_stored_logins(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(H_MAC, "huawei_hg8xxx", "root", "secret", name="gw")
    credentials.store(M1_MAC, "miwifi", "admin", "mesh-pw", name="mesh-1", make_default=False)
    assert cli.main(["login", "--list", "--json"]) == 0
    rows = {r["ip"]: r["login"] for r in json.loads(capsys.readouterr().out)["routers"]}
    assert rows == {GATEWAY: "stored", NODE_1: "stored", NODE_2: "none", ATTIC: "none"}
    # a Huawei login ends the browser's session and a wrong password spends a lockout attempt
    assert (world.huawei.logins, world.m1.logins) == (0, 0)
    assert (world.huawei.token_requests, len(world.huawei.sent)) == (0, 0)


def test_list_check_reports_ok_stored_but_failing_none_and_stale(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(H_MAC, "huawei_hg8xxx", "root", "secret", name="gw")
    credentials.store(M1_MAC, "miwifi", "admin", "mesh-pw", name="mesh-1", make_default=False)
    credentials.store(M2_MAC, "miwifi", "admin", "stale-pw", name="mesh-2", make_default=False)
    assert cli.main(["login", "--list", "--check", "--json"]) == 0
    rows = {r["ip"]: r["login"] for r in json.loads(capsys.readouterr().out)["routers"]}
    assert rows == {GATEWAY: "ok", NODE_1: "ok", NODE_2: "stored-but-failing", ATTIC: "none"}
    assert world.huawei.logins == 1  # exactly one real login, asked for
    # a stale entry saved under an address a different device answers at
    data = credentials.load_file()
    del data["routers"][H_MAC]
    data["stale"][GATEWAY] = {"driver": "ubee_evw32c", "username": "admin", "password": "old"}
    credentials.save_file(data)
    assert cli.main(["login", "--list", "--json"]) == 0
    rows = {r["ip"]: r["login"] for r in json.loads(capsys.readouterr().out)["routers"]}
    assert rows[GATEWAY] == "none"


def test_a_stored_router_that_is_not_on_the_lan_is_listed_as_such(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store("02:00:00:00:09:09", "openwrt", "root", "p", name="shed-ap")
    assert cli.main(["login", "--list", "--json"]) == 0
    rows = {r["name"]: r for r in json.loads(capsys.readouterr().out)["routers"]}
    assert rows["shed-ap"]["login"] == "stored, not on the LAN" and rows["shed-ap"]["ip"] is None


# ── logging into all ─────────────────────────────────────────────────────────
def test_login_all_with_one_failing_node_stores_only_the_good_ones(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    prompts.answers[NODE_2] = "typo"  # the second node's password is mistyped
    code = cli.main(["login"])
    out, err = capsys.readouterr()
    assert code == 8  # the first failure's code
    stored = {e.mac: e for e in credentials.entries()}
    assert set(stored) == {H_MAC, M1_MAC}  # the Huawei and the first node; not the failed one
    assert stored[H_MAC].password == "secret" and stored[M1_MAC].password == "mesh-pw"
    assert stored[M1_MAC].name == "Xiaomi Synth Mesh One"
    assert world.m2.logins == 3 and world.m2.token is None  # capped attempts, no session left
    assert "rejected the login" in err and "nothing was stored" in err
    assert out.splitlines()[0].startswith("stored: logged in to 192.168.0.1")  # no table up front
    assert "no driver" not in err  # the outcome is reported once, on stdout
    assert "skipped: 192.168.0.30 (router-attic): no driver (netprint says:" in out
    assert "failed: 192.168.0.21" in out and "router-attic" in out
    assert "summary: 2 stored, 1 skipped (no driver), 1 failed." in out
    assert "succeeded: Huawei HG8145X6-6Te (192.168.0.1), Xiaomi Synth Mesh One" in out
    assert "failed: Synth Mesh Two (192.168.0.21)" in out
    # only the gateway became the default
    assert credentials.default_id() == H_MAC
    # every session opened was closed again
    assert (world.huawei.logins, world.huawei.logouts) == (1, 1)
    assert (world.m1.logouts, world.m2.logouts) == (world.m1.logins, 0)


def test_the_provenance_of_host_and_driver_is_printed(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["login", "--only", GATEWAY])
    err = capsys.readouterr().err
    assert f"{GATEWAY}: host from the selector; driver huawei_hg8xxx from the GET-only probe" in err


def test_a_stale_entry_at_an_address_is_not_used_and_is_removed_after_login(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.load_file()
    data["stale"][GATEWAY] = {
        "driver": "ubee_evw32c",
        "username": "admin",
        "password": "old-ubee-pw",
        "reason": "192.168.0.1 answers as a Huawei, not ubee_evw32c",
    }
    credentials.save_file(data)
    assert cli.main(["login", "--only", "huawei"]) == 0
    out, err = capsys.readouterr()
    assert "ubee" not in (out + err).lower()
    assert "login saved for this address is stale" not in err
    assert prompts.asked and all("huawei_hg8xxx" in p for p in prompts.asked)
    assert all("ubee" not in p.lower() for p in prompts.asked)
    assert GATEWAY not in credentials.load_file()["stale"]
    assert world.huawei.logins == 1  # one login: the typed password, never the old one
    assert credentials.entry(H_MAC).password == "secret"  # type: ignore[union-attr]


def test_a_stored_login_is_skipped_without_sending_anything_unless_refresh(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(H_MAC, "huawei_hg8xxx", "root", "secret", name="gw")
    assert cli.main(["login", "--only", GATEWAY]) == 0
    assert "login already stored; no login was sent" in capsys.readouterr().out
    assert prompts.asked == [] and world.huawei.logins == 0
    assert cli.main(["login", "--only", GATEWAY, "--refresh"]) == 0
    assert len(prompts.asked) == 1


def test_the_same_password_is_offered_for_the_other_xiaomi_nodes(
    world: World,
    prompts: Prompts,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    world.m2.password = "mesh-pw"  # one password across the mesh
    monkeypatch.setattr(builtins, "input", lambda prompt="": "y")
    assert cli.main(["login", "xiaomi"]) == 0
    err = capsys.readouterr().err  # the question names where the password would go
    assert err.count("also try this password on:") == 1 and f"({NODE_2})" in err
    assert len(prompts.asked) == 1  # typed once, for the first node
    assert {e.mac for e in credentials.entries()} == {M1_MAC, M2_MAC}
    assert credentials.entry(M2_MAC).password == "mesh-pw"  # type: ignore[union-attr]


def test_a_shared_password_that_a_node_rejects_falls_back_to_asking(
    world: World,
    prompts: Prompts,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(builtins, "input", lambda prompt="": "y")
    assert cli.main(["login", "xiaomi"]) == 0  # node two has its own password
    assert "the shared password was not accepted" in capsys.readouterr().err
    assert len(prompts.asked) == 2
    assert credentials.entry(M2_MAC).password == "other-pw"  # type: ignore[union-attr]


def test_a_driver_selector_narrows_to_every_router_of_that_family(
    world: World, prompts: Prompts
) -> None:
    assert cli.main(["login", "miwifi"]) == 0
    assert {e.mac for e in credentials.entries()} == {M1_MAC, M2_MAC}
    assert world.huawei.logins == 0


def test_stdin_password_needs_exactly_one_router(
    world: World,
    prompts: Prompts,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main(["login", "--password-stdin"]) == 2
    assert "--password-stdin with 4 routers" in capsys.readouterr().err
    assert cli.main(["login", "miwifi", "--password-stdin"]) == 2  # still two
    assert credentials.entries() == []
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main(["login", GATEWAY, "--password-stdin"]) == 0
    assert credentials.entry(H_MAC) is not None and prompts.asked == []


def test_a_router_no_driver_speaks_to_is_an_error_when_named(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "router-attic"]) == 2
    err = capsys.readouterr().err
    assert "could not tell which router 192.168.0.30 is" in err and "netprint says" in err
    assert "issues" in err
    assert prompts.asked == []


def test_a_terminal_that_cannot_hide_the_password_stops_the_whole_run(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import warnings

    def echoing(prompt: str) -> str:
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
        return "typed"

    monkeypatch.setattr(getpass, "getpass", echoing)
    assert cli.main(["login"]) == 2
    assert "this terminal would show it as you type" in capsys.readouterr().err
    assert credentials.entries() == [] and world.m1.logins == 0


def test_name_and_the_inventory_learn_what_the_login_found_out(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", GATEWAY, "--name", "the-gateway"]) == 0
    capsys.readouterr()
    assert credentials.entry(H_MAC).name == "the-gateway"  # type: ignore[union-attr]
    with Inventory() as inv:
        (device,) = [d for d in inv.devices("all") if d["mac"] == H_MAC]
    assert device["hostname"] == "the-gateway"
    assert device["model"] == "HG8145X6-6Te" and device["brand"] == "Huawei"
    assert routers.select("the-gateway", routers.known_routers()).mac == H_MAC


def test_the_macs_a_router_reports_become_part_of_its_identity(
    world: World, prompts: Prompts
) -> None:
    world.m1.mac = "02:00:00:00:02:2f"  # the node reports another LAN MAC than ARP shows
    assert cli.main(["login", NODE_1]) == 0
    entry = credentials.entry(M1_MAC)
    assert entry is not None and entry.macs == (M1_MAC, "02:00:00:00:02:2f")
    assert (
        credentials.entry("02:00:00:00:02:2F") is entry
        or credentials.entry("02:00:00:00:02:2F") == entry
    )


def test_nothing_found_is_a_missing_target(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login"]) == 5
    assert "no router found on the LAN" in capsys.readouterr().err


def test_a_failed_login_changes_the_stored_login_of_nobody(
    world: World, prompts: Prompts, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(M1_MAC, "miwifi", "admin", "old-but-kept", name="mesh-1")
    prompts.answers[NODE_1] = "wrong"
    assert cli.main(["login", NODE_1, "--refresh"]) == 8
    assert credentials.entry(M1_MAC).password == "old-but-kept"  # type: ignore[union-attr]
