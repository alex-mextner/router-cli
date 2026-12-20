"""credentials.json version 1 (keyed by IP) -> version 2 (keyed by MAC), once.

The owner's case, with synthetic values: an IP-keyed Ubee entry for 192.168.0.1 that is now
answered by a Huawei gateway, and a Xiaomi node entry for 192.168.0.20 that is still a Xiaomi
node. The stale Ubee password must never be sent to the Huawei, nothing may be lost, and the
old file is kept (0600)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from fakelan import FakeLan, MiNode
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials, routers

HUAWEI_MAC = "02:00:00:00:01:01"
MI_MAC = "02:00:00:00:02:20"
GATEWAY, NODE = "192.168.0.1", "192.168.0.20"


def write_v1(rows: dict[str, dict[str, str]], default: str | None = None) -> Path:
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": rows, "default": default or next(iter(rows))}, indent=2))
    path.chmod(0o600)
    return path


OWNERS_FILE = {
    GATEWAY: {"driver": "ubee_evw32c", "username": "admin", "password": "old-ubee-pw"},
    NODE: {"driver": "miwifi", "username": "admin", "password": "mesh-pw"},
}


@pytest.fixture
def lan(fakelan: FakeLan) -> FakeLan:
    """The Ubee's address now answers as a Huawei ONT; the Xiaomi node is where it was."""
    fakelan.add(GATEWAY, HUAWEI_MAC, HuaweiFake())
    fakelan.add(NODE, MI_MAC, MiNode(NODE, MI_MAC))
    return fakelan


def test_the_owners_file_the_stale_ubee_is_kept_but_never_used(
    lan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    write_v1(OWNERS_FILE)
    data = credentials.load_file()
    err = capsys.readouterr().err

    assert data["version"] == 2
    # the Xiaomi node moved to its MAC, password intact
    assert list(data["routers"]) == [MI_MAC]
    node = data["routers"][MI_MAC]
    assert (node["driver"], node["username"], node["password"]) == ("miwifi", "admin", "mesh-pw")
    # the Ubee entry is stale: kept with the reason, bound to nothing usable
    stale = data["stale"][GATEWAY]
    assert stale["driver"] == "ubee_evw32c" and stale["password"] == "old-ubee-pw"
    assert "Huawei HG8145X6-6Te" in stale["reason"] and "huawei_hg8xxx" in stale["reason"]
    assert stale["found_mac"] == HUAWEI_MAC
    assert credentials.entry(HUAWEI_MAC) is None  # no login for the Huawei
    assert credentials.password_for(HUAWEI_MAC, "huawei_hg8xxx", "admin") is None
    # reported once, with the way out, and no password in the report
    assert err.count("stale") >= 1 and f"router forget {GATEWAY}" in err
    assert "old-ubee-pw" not in err and "mesh-pw" not in err
    # the default was the Ubee; the Xiaomi node is a mesh node (an access point) and is never
    # "the router" the other commands talk to: no default, so the gateway decides
    assert credentials.default_id() == ""


def test_the_stale_password_is_never_sent_to_the_new_box(
    lan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    write_v1(OWNERS_FILE)
    huawei = lan.devices[GATEWAY].transport
    assert isinstance(huawei, HuaweiFake)
    assert cli.main(["status", "--host", GATEWAY]) == 8  # nothing stored for this box
    err = capsys.readouterr().err
    assert "router login" in err
    assert huawei.logins == 0 and huawei.token_requests == 0
    assert credentials.load_file()["stale"][GATEWAY]["password"] == "old-ubee-pw"


def test_a_backup_of_the_old_file_is_written_private_before_the_new_one(lan: FakeLan) -> None:
    original = write_v1(OWNERS_FILE).read_text()
    credentials.load_file()
    backup = credentials.path().with_name("credentials.json.v1.bak")
    assert backup.read_text() == original
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(credentials.path().stat().st_mode) == 0o600
    assert stat.S_IMODE(credentials.path().parent.stat().st_mode) == 0o700


def test_the_migration_runs_once(lan: FakeLan) -> None:
    write_v1(OWNERS_FILE)
    first = credentials.load_file()
    assert credentials.load_file() == first
    names = sorted(
        p.name for p in credentials.path().parent.iterdir() if not p.name.endswith(".lock")
    )
    assert names == ["credentials.json", "credentials.json.v1.bak"]


def test_every_password_survives(lan: FakeLan) -> None:
    lan.add("192.168.0.30", "02:00:00:00:03:30", MiNode("192.168.0.30", "02:00:00:00:03:30"))
    rows = {
        **OWNERS_FILE,
        "192.168.0.30": {"driver": "miwifi", "username": "admin", "password": "third"},
        "192.168.0.99": {"driver": "openwrt", "username": "root", "password": "away"},
    }
    write_v1(rows)
    data = credentials.load_file()
    kept = {r["password"] for r in data["routers"].values()}
    kept |= {r["password"] for r in data["stale"].values()}
    kept |= {r["password"] for r in data["pending"].values()}
    assert kept == {"old-ubee-pw", "mesh-pw", "third", "away"}


def test_an_unreachable_entry_is_kept_pending_under_its_old_address(lan: FakeLan) -> None:
    write_v1({"192.168.0.99": {"driver": "openwrt", "username": "root", "password": "away"}})
    data = credentials.load_file()
    assert data["routers"] == {}
    pending = data["pending"]["192.168.0.99"]
    assert pending["password"] == "away" and "did not answer" in pending["reason"]
    assert pending.get("was_default") is True
    # it survives later reads and unrelated writes
    credentials.store("02:00:00:00:09:09", "miwifi", "admin", "x", make_default=False)
    assert credentials.load_file()["pending"]["192.168.0.99"]["password"] == "away"


def test_a_pending_entry_binds_when_its_address_answers_again(
    lan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    write_v1({"192.168.0.99": {"driver": "miwifi", "username": "admin", "password": "away"}})
    credentials.load_file()
    capsys.readouterr()
    lan.add("192.168.0.99", "02:00:00:00:09:99", MiNode("192.168.0.99", "02:00:00:00:09:99"))
    (stored,) = routers.stored()  # the next use retries it
    assert stored.mac == "02:00:00:00:09:99" and stored.password == "away"
    data = credentials.load_file()
    assert data["pending"] == {} and data["default"] == "02:00:00:00:09:99"
    assert "bound to its MAC" in capsys.readouterr().err


def test_a_pending_entry_stays_while_the_address_is_silent(lan: FakeLan) -> None:
    write_v1({"192.168.0.99": {"driver": "miwifi", "username": "admin", "password": "away"}})
    credentials.load_file()
    assert routers.stored() == []
    assert credentials.load_file()["pending"]["192.168.0.99"]["password"] == "away"


def test_a_host_that_answers_arp_but_not_http_cannot_be_verified_so_it_waits(
    lan: FakeLan,
) -> None:
    lan.add("192.168.0.40", "02:00:00:00:04:40")  # no web server
    write_v1({"192.168.0.40": {"driver": "miwifi", "username": "admin", "password": "p"}})
    data = credentials.load_file()
    assert data["routers"] == {} and "not HTTP" in data["pending"]["192.168.0.40"]["reason"]


def test_two_old_entries_for_one_box_lose_nothing(lan: FakeLan) -> None:
    lan.devices["192.168.0.21"] = lan.devices[NODE]  # the same node under a second address
    write_v1(
        {
            NODE: {"driver": "miwifi", "username": "admin", "password": "one"},
            "192.168.0.21": {"driver": "miwifi", "username": "admin", "password": "two"},
        }
    )
    data = credentials.load_file()
    assert len(data["routers"]) == 1
    passwords = {r["password"] for r in data["routers"].values()}
    passwords |= {r["password"] for r in data["pending"].values()}
    assert passwords == {"one", "two"}


def test_a_password_in_the_os_keyring_moves_to_the_mac_keyed_item(
    lan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault: dict[str, str] = {credentials.key_for("miwifi", NODE, "admin"): "from-keyring"}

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
    write_v1({NODE: {"driver": "miwifi", "username": "admin"}})
    data = credentials.load_file()
    assert MI_MAC in data["routers"] and "password" not in data["routers"][MI_MAC]
    assert credentials.password_for(MI_MAC, "miwifi", "admin") == "from-keyring"
    assert vault[credentials.key_for("miwifi", MI_MAC, "admin")] == "from-keyring"


def test_a_keyring_that_cannot_be_copied_leaves_the_entry_pending(
    lan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(credentials, "keyring_stores", lambda: [])
    write_v1({NODE: {"driver": "miwifi", "username": "admin"}})
    data = credentials.load_file()
    assert data["routers"] == {} and NODE in data["pending"]


def test_a_hand_written_v1_file_keeps_its_mode_checks(lan: FakeLan) -> None:
    path = write_v1(OWNERS_FILE)
    # codeql[py/overly-permissive-file]
    # Justified: a deliberately loosened throwaway file, to prove it is refused.
    os.chmod(path, 0o644)
    with pytest.raises(Exception, match="readable by other users"):
        credentials.load_file()
    assert not path.with_name("credentials.json.v1.bak").exists()
