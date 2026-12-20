"""`router login --driver keenetic` through ``cli.main`` on the fake LAN: the GET-only look, one
hashed login, the stored entry (by the router's MAC, with every MAC `info()` reports), and the
commands that run from it afterwards. The driver's own behaviour is ``test_keenetic.py``."""

from __future__ import annotations

import getpass
import json

import pytest
from fakelan import FakeLan
from keenetic_fakes import KeeneticFake

from router_cli import cli, credentials
from router_cli.commands import doctor

HOST = "192.168.0.1"
MAC = "02:00:00:00:10:00"  # the LAN bridge: what ARP shows and what info() lists first
ARGV = ["login", "--driver", "keenetic", "--host", HOST, "--user", "admin"]


class Prompt:
    def __init__(self) -> None:
        self.reply = "secret"
        self.asked: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        return self.reply


@pytest.fixture
def lan(monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan) -> KeeneticFake:
    fake = KeeneticFake()
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    return fake


@pytest.fixture
def prompt(monkeypatch: pytest.MonkeyPatch) -> Prompt:
    answer = Prompt()
    monkeypatch.setattr(getpass, "getpass", answer)
    return answer


def test_login_looks_first_sends_one_hashed_post_and_stores_by_mac(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    out, err = capsys.readouterr()
    assert "challenge-response login" in err and "never retries" in err
    assert prompt.asked == [f"password for admin@{HOST} (keenetic): "]
    assert f"logged in to {HOST} as admin" in out
    entry = credentials.entry(MAC)
    assert entry is not None
    assert (entry.driver, entry.username, entry.password) == ("keenetic", "admin", "secret")
    assert lan.logins == 1
    (login,) = [r for r in lan.sent if r.kind == "login"]
    assert "secret" not in json.dumps(login.json_body)  # only the challenge proof is sent
    assert {r.kind for r in lan.sent} == {"login"}  # no write, nothing but the one login
    # every MAC the router reports is stored with the entry, so it is found again by any of them
    assert credentials.entry("02:00:00:00:10:01") == entry


def test_a_wrong_password_is_one_attempt_and_nothing_is_stored(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.reply = "wrong"
    assert cli.main(ARGV) != 0
    assert "rejected the login" in capsys.readouterr().err
    assert lan.logins == 1 and credentials.entry(MAC) is None


def test_an_ndw4_only_router_is_refused_before_the_password_is_asked(
    monkeypatch: pytest.MonkeyPatch,
    fakelan: FakeLan,
    prompt: Prompt,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = KeeneticFake(ndw4=True, ndw2=False, challenge=False)
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    assert cli.main(ARGV) == 6
    assert "ndw4" in capsys.readouterr().err
    assert prompt.asked == [] and fake.logins == 0 and credentials.entry(MAC) is None


def test_status_uptime_and_devices_run_from_what_login_stored(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    def run(*argv: str) -> tuple[int, str]:
        lan.expire()  # each command is a new process: a new cookie jar, no session
        code = cli.main(list(argv))
        return code, capsys.readouterr().out

    assert run(*ARGV)[0] == 0
    code, out = run("status", "--json", "--host", HOST)
    status = json.loads(out)
    assert code == 0 and status["router"]["driver"] == "keenetic"
    assert status["uptime_s"] == 123456 and status["router"]["macs"][0] == MAC
    code, out = run("uptime", "--json", "--host", HOST)
    assert code == 0 and json.loads(out)["uptime_s"] == 123456
    code, out = run("devices", "--json", "--host", HOST)
    assert code == 0 and "02:00:00:00:20:01" in out
    assert lan.logins == 4  # one per command, none repeated
