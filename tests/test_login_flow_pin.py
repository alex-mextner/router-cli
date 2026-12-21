"""The login FLOW seen at ``router login`` is stored with the login (like scheme and port) and a
stored password is never sent through a weaker flow: not by a later command, and not by
``router login --check``, which must not open a fresh driver that has not seen the refusal."""

from __future__ import annotations

import getpass
import json

import pytest
from asus_fakes import AsusFake
from fakelan import FakeLan
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials
from router_cli.commands import doctor

HOST = "192.168.0.1"
MAC = "02:00:00:00:0a:01"


@pytest.fixture
def asus(monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan) -> AsusFake:
    fake = AsusFake(flow="v2")
    fake.base_url = f"http://{HOST}"
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    return fake


@pytest.fixture
def typed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []

    def getpass_(prompt: str) -> str:
        asked.append(prompt)
        return "secret"

    monkeypatch.setattr(getpass, "getpass", getpass_)
    return asked


def test_router_login_stores_the_flow_it_logged_in_with(asus: AsusFake, typed: list[str]) -> None:
    assert cli.main(["login", "--driver", "asuswrt", "--host", HOST, "--user", "admin"]) == 0
    entry = credentials.entry(MAC)
    assert entry is not None and entry.flow == "v2"
    assert json.loads(credentials.path().read_text())["routers"][MAC]["flow"] == "v2"


def test_a_later_command_refuses_a_weaker_flow_than_the_stored_one(
    asus: AsusFake, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret", flow="v2")
    asus.flow = "legacy"  # another box (or a firmware reset) answers at the address now
    assert cli.main(["status"]) == 8
    assert "weaker" in capsys.readouterr().err
    assert asus.logins == 0  # the password was never sent, not even in the weak flow


def test_login_check_does_not_walk_around_a_refusal_with_a_fresh_driver(
    asus: AsusFake, typed: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret", flow="v2")
    asus.flow = "legacy"
    assert cli.main(["login", "--driver", "asuswrt", "--host", HOST, "--check"]) == 8
    err = capsys.readouterr().err
    assert "weaker" in err and "asking again" not in err
    assert typed == []  # nobody was asked for a password to send through the weak flow
    assert asus.logins == 0


def test_a_refused_check_is_not_called_a_failing_password(
    asus: AsusFake, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret", flow="v2")
    asus.flow = "legacy"
    assert cli.main(["login", "--list", "--check"]) == 0
    out = capsys.readouterr().out
    assert "refused" in out and "stored-but-failing" not in out


def test_a_login_stored_without_a_flow_still_logs_in_whatever_the_page_offers(
    asus: AsusFake,
) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret")  # an older file: no flow recorded
    asus.flow = "legacy"
    assert cli.main(["status"]) == 0
    assert asus.logins == 1


# ── the field itself ─────────────────────────────────────────────────────────
def test_an_unknown_or_malformed_flow_in_the_file_is_ignored(fakelan: FakeLan) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret", flow="v2")
    document = json.loads(credentials.path().read_text())
    for bad in ("V2; rm -rf", "x" * 40, 7, None, ["v2"]):
        document["routers"][MAC]["flow"] = bad
        credentials.path().write_text(json.dumps(document))
        entry = credentials.entry(MAC)
        assert entry is not None and entry.flow == ""


def test_a_re_login_keeps_the_flow_for_the_same_driver_only(fakelan: FakeLan) -> None:
    credentials.store(MAC, "asuswrt", "admin", "secret", flow="v2")
    credentials.store(MAC, "asuswrt", "admin", "changed")  # `router password` stores no flow
    assert credentials.entry(MAC).flow == "v2"  # type: ignore[union-attr]
    credentials.store(MAC, "huawei_hg8xxx", "root", "secret")  # another family: not its flow
    assert credentials.entry(MAC).flow == ""  # type: ignore[union-attr]


def test_a_family_with_one_flow_stores_none(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, typed: list[str]
) -> None:
    fakelan.add(HOST, MAC, HuaweiFake())
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    assert cli.main(["login", "--driver", "huawei", "--host", HOST, "--user", "root"]) == 0
    entry = credentials.entry(MAC)
    assert entry is not None and entry.flow == ""
