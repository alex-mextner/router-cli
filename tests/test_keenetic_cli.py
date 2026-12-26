"""`router login --driver keenetic` through ``cli.main`` on the fake LAN: the GET-only look, one
hashed login, the stored entry (by the router's MAC, with every MAC `info()` reports), and the
commands that run from it afterwards. The driver's own behaviour is ``test_keenetic.py``."""

from __future__ import annotations

import getpass
import json

import pytest
from fakelan import FakeLan
from keenetic_fakes import KeeneticFake, error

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
    assert "challenge-response login" in err and "asks again after a rejection" in err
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


def test_a_wrong_password_is_asked_again_up_to_the_cap_and_nothing_is_stored(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.reply = "wrong"
    assert cli.main(ARGV) != 0
    assert "rejected the login" in capsys.readouterr().err
    assert lan.logins == 3 and len(prompt.asked) == 3 and credentials.entry(MAC) is None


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


# ── a display read that fails after a verified, saved write ──────────────────
def _fail_the_table_once_it_is_saved(fake: KeeneticFake) -> None:
    """The write and its read-back succeed; the listing that follows the save does not."""
    original = fake.get

    def get(path: str) -> str:
        saved = sum(1 for r in fake.sent if r.kind == "write") >= 2  # the change, then the save
        if saved and path == "/rci/ip/dhcp/host":
            raise error(500)
        return original(path)

    fake.get = get  # type: ignore[method-assign]


def test_a_failed_listing_after_a_saved_reservation_does_not_deny_the_change(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    lan.expire()
    _fail_the_table_once_it_is_saved(lan)
    capsys.readouterr()
    code = cli.main(["reserve", "02:00:00:00:20:09", "192.168.0.61", "--host", HOST, "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert {"mac": "02:00:00:00:20:09", "ip": "192.168.0.61"} in lan.static
    document = json.loads(captured.out)
    assert document["executed"] is True and "result" not in document
    assert document["listing_error"]["what"]  # reported beside the verified outcome
    assert "applied, but listing the result failed" in captured.err
    assert "nothing was changed" not in captured.err


def test_a_failed_listing_after_a_saved_removal_does_not_deny_the_change(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    lan.expire()
    _fail_the_table_once_it_is_saved(lan)
    capsys.readouterr()
    code = cli.main(["unreserve", "02:00:00:00:20:01", "--host", HOST, "--yes"])
    captured = capsys.readouterr()
    assert code == 0
    assert all(row["mac"] != "02:00:00:00:20:01" for row in lan.static)
    assert "done:" in captured.out
    assert "applied, but listing the result failed" in captured.err


def test_a_failed_write_is_still_a_failure(
    lan: KeeneticFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    lan.expire()
    lan.write_answer = "not json"
    code = cli.main(["reserve", "02:00:00:00:20:09", "192.168.0.61", "--host", HOST])
    assert code != 0 and "applied, but listing" not in capsys.readouterr().err
