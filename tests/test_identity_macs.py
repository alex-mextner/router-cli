"""The identity layer learns a router's MACs from ``driver.info().macs``: for every vendor
driver, ``router login`` stores the whole set under the LAN MAC, so a later address change or a
radio BSSID still finds the router."""

from __future__ import annotations

import argparse
import io
import json
from collections.abc import Callable
from urllib.parse import urlsplit

import pytest
from asus_fakes import AsusFake
from fakelan import FakeLan
from fritz_fakes import FritzFake
from helpers import creds
from keenetic_fakes import KeeneticFake
from mikrotik_fakes import RouterOSFake
from tp_link_fakes import TEST_LOGIN, LegacyFake, LuciFake

from router_cli import cli, credentials, drivers
from router_cli.commands import _common as C
from router_cli.http import Transport
from router_cli.routers import macs_of

# (id, driver, the box, login user, login password)
LAN = "02:00:00:00:00:01"

VENDORS: list[tuple[str, str, Callable[[], Transport], str, str]] = [
    ("tp-link modern", "tp_link", lambda: LuciFake(), "admin", TEST_LOGIN),
    ("tp-link legacy", "tp_link", lambda: LegacyFake(), "admin", TEST_LOGIN),
    ("mikrotik", "mikrotik", lambda: RouterOSFake(), "admin", "secret"),
    ("keenetic", "keenetic", lambda: KeeneticFake(), "admin", "secret"),
    ("asuswrt", "asuswrt", lambda: AsusFake(), "admin", "secret"),
    ("fritzbox", "fritzbox", lambda: FritzFake(), "tester", "secret"),
]


@pytest.mark.parametrize(
    ("driver", "make", "user", "password"),
    [v[1:] for v in VENDORS],
    ids=[v[0] for v in VENDORS],
)
def test_login_stores_every_mac_the_driver_reports(
    fakelan: FakeLan,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    driver: str,
    make: Callable[[], Transport],
    user: str,
    password: str,
) -> None:
    # what the driver itself says its MACs are
    reported = drivers.DRIVERS[driver](make(), creds(user, password))
    reported.login(user, password)
    expected = reported.info().macs
    assert len(expected) >= 1
    # the same kind of box on the LAN, seen by ARP under its LAN MAC only
    box = make()
    host = urlsplit(box.base_url).hostname or ""
    fakelan.add(host, expected[0], box)
    monkeypatch.setattr("sys.stdin", io.StringIO(password + "\n"))
    argv = ["login", "--host", host, "--user", user, "--password-stdin", "--json"]
    assert cli.main(argv) == 0, capsys.readouterr().err
    row = json.loads(capsys.readouterr().out)
    assert row["driver"] == driver
    saved = credentials.entry(expected[0])
    assert saved is not None and saved.mac == expected[0]  # keyed by the LAN MAC
    assert set(saved.macs) == set(macs_of(expected))


def test_status_prints_the_routers_macs_and_json_carries_them(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    box = FritzFake()
    reported = drivers.DRIVERS["fritzbox"](box, creds("tester", "secret"))
    reported.login("tester", "secret")
    macs = reported.info().macs
    fakelan.add("192.168.0.1", macs[0], box)
    credentials.store(macs[0], "fritzbox", "tester", "secret", name="box")
    assert cli.main(["status", "--host", "192.168.0.1"]) == 0
    assert f"mac        {', '.join(macs)}" in capsys.readouterr().out
    assert cli.main(["status", "--host", "192.168.0.1", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["router"]["macs"] == macs


@pytest.mark.parametrize("driver", ["tp_link", "mikrotik", "keenetic", "asuswrt"])
def test_these_families_log_in_as_admin_unless_told_otherwise(driver: str) -> None:
    args = argparse.Namespace(user=None)
    assert C.resolve_user(args, None, driver) == "admin"


def test_a_fritzbox_has_no_default_user_but_only_a_login_refuses_without_one(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    args = argparse.Namespace(user=None)
    assert C.resolve_user(args, None, "fritzbox") == ""  # never a guessed "admin"
    assert C.resolve_user(argparse.Namespace(user="tester"), None, "fritzbox") == "tester"
    box = FritzFake()
    fakelan.add("192.168.0.1", LAN, box)
    # `router login` says what is missing, names the host, and sends nothing
    assert cli.main(["login", "--host", "192.168.0.1"]) == 2
    err = capsys.readouterr().err
    assert "--user" in err and "192.168.0.1" in err
    assert box.rejected_auths == 0 and not box.client_auths
    # a command that only reads or lists is not told to pass --user it could not use
    assert cli.main(["settings", "--host", "192.168.0.1", "--driver", "fritzbox", "--json"]) == 0
    json.loads(capsys.readouterr().out)
    # doctor still reports instead of crashing, and sends no login
    assert cli.main(["doctor", "--host", "192.168.0.1", "--json"]) == 8  # not logged in
    rows = json.loads(capsys.readouterr().out)
    assert "no user: none stored" in json.dumps(rows)
    assert not box.client_auths


def test_a_stored_fritzbox_entry_without_a_user_sends_no_authentication(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    box = FritzFake()
    fakelan.add("192.168.0.1", LAN, box)
    credentials.store(LAN, "FRITZBOX", "", "secret", name="box")  # hand-written: no user, odd case
    assert cli.main(["status", "--host", "192.168.0.1"]) == 8  # not logged in
    capsys.readouterr()
    assert not box.client_auths and box.rejected_auths == 0
    assert cli.main(["login", "--list", "--check", "--json"]) == 0
    capsys.readouterr()
    assert not box.client_auths and box.rejected_auths == 0
