"""A repeater, access point or mesh node never replaces the gateway as the default router. The
role is the DEVICE's (a FRITZ!Repeater runs the FRITZ driver family of the FRITZ!Box), so it is
read from the device at login and stored with the login: the driver class alone cannot tell."""

from __future__ import annotations

import getpass

import pytest
from fakelan import FakeLan
from fritz_fakes import FRITZ, FritzFake

from router_cli import cli, credentials
from router_cli.commands import doctor

HOST = "192.168.0.1"
MAC = "02:00:00:00:0b:01"
OTHER = "02:00:00:00:0b:02"


def _lan(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, fake: FritzFake, mac: str = MAC
) -> None:
    fakelan.add(HOST, mac, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "secret")


def _repeater() -> FritzFake:
    return FritzFake(
        description=(FRITZ / "tr64desc_repeater.xml").read_text(),
        boxinfo_text=(FRITZ / "jason_boxinfo_repeater.xml").read_text(),
    )


ARGV = ["login", "--driver", "fritzbox", "--host", HOST, "--user", "tester"]


def test_a_repeater_is_not_made_the_default_router(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    _lan(monkeypatch, fakelan, _repeater())
    assert cli.main(ARGV) == 0
    entry = credentials.entry(MAC)
    assert entry is not None and entry.access_point
    assert credentials.default_id() == ""  # not even as the only stored router


def test_a_fritzbox_router_still_becomes_the_default(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    _lan(monkeypatch, fakelan, FritzFake())
    assert cli.main(ARGV) == 0
    entry = credentials.entry(MAC)
    assert entry is not None and not entry.access_point
    assert credentials.default_id() == MAC


def test_a_repeater_logged_in_after_the_gateway_does_not_take_the_default(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    credentials.store(OTHER, "ubee_evw32c", "admin", "pw")  # the gateway's login, the default
    assert credentials.default_id() == OTHER
    _lan(monkeypatch, fakelan, _repeater())
    assert cli.main([*ARGV, "--no-default"]) == 0  # explicit: never the default either way
    assert credentials.default_id() == OTHER
    assert cli.main(ARGV) == 0  # and without the flag the repeater still does not take it
    assert credentials.default_id() == OTHER


def test_the_stored_role_survives_a_password_change_and_is_dropped_with_the_driver(
    fakelan: FakeLan,
) -> None:
    credentials.store(MAC, "fritzbox", "tester", "secret", access_point=True)
    credentials.store(MAC, "fritzbox", "tester", "changed")  # `router password` does not know it
    entry = credentials.entry(MAC)
    assert entry is not None and entry.access_point
    credentials.store(MAC, "ubee_evw32c", "admin", "pw")  # another family: another device
    entry = credentials.entry(MAC)
    assert entry is not None and not entry.access_point
