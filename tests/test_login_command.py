"""`router login`, as the owner meets it after a gateway swap: a Huawei ONT answers at the address
where credentials.json still holds a Ubee. The command must look before it asks, never ask for a
password it will not send, refuse to guess a driver the host does not answer to, and leave the
saved login alone unless the new one worked. The last test runs the whole sequence the owner
is told to run: login, doctor, status, uptime."""

from __future__ import annotations

import getpass
import io
import json
import warnings
from pathlib import Path

import pytest
from helpers import UbusFake
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials
from router_cli._errors import NetworkError, RouterError
from router_cli.commands import _common, doctor, login

HOST = "192.168.0.1"
ARGV = ["login", "--driver", "huawei", "--host", HOST, "--user", "root"]
OLD_ENTRY = ("ubee_evw32c", "admin", "old-ubee-pw")  # what credentials.json held for the Ubee


class Prompt:
    """Stands in for getpass: records what it was asked, answers with ``reply``."""

    def __init__(self) -> None:
        self.reply = "secret"
        self.asked: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        return self.reply


@pytest.fixture
def lan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> HuaweiFake:
    """A Huawei ONT at the address; credentials.json (in a temp dir) holds the old Ubee."""
    fake = HuaweiFake()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))
    for name in ("DRIVER", "HOST", "USER"):
        monkeypatch.delenv(f"ROUTER_CLI_{name}", raising=False)
    for module in (login, _common, doctor):
        monkeypatch.setattr(module, "HttpTransport", lambda base, timeout=8.0: fake)
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    credentials.store(HOST, *OLD_ENTRY)
    return fake


@pytest.fixture
def prompt(monkeypatch: pytest.MonkeyPatch) -> Prompt:
    answer = Prompt()
    monkeypatch.setattr(getpass, "getpass", answer)
    return answer


def saved() -> tuple[str, str, str]:
    entry = credentials.entry(HOST)
    assert entry is not None
    return entry.driver, entry.username, entry.password


def test_it_looks_at_the_gateway_before_it_asks_for_the_password(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    out, err = capsys.readouterr()
    assert (
        "Huawei HG8145X6-X0: the gateway locks its login after 3 bad attempts (0 so far); "
        "router-cli sends your password once and never retries"
    ) in err
    assert prompt.asked == [f"password for root@{HOST} (huawei_hg8xxx): "]
    assert "logged in to 192.168.0.1 as root" in out
    assert "next: `router doctor`" in out
    assert saved() == ("huawei_hg8xxx", "root", "secret")
    assert (lan.logins, lan.logouts) == (1, 1)  # the session that proved it was closed again


@pytest.mark.parametrize(
    ("setup", "code", "words"),
    [
        ({"bad_attempts": 3, "lock_left_s": 60}, 8, "has locked its login"),
        ({"bad_attempts": 2}, 8, "nearly locked"),
        ({"encrypted": True}, 6, "encrypted login"),
    ],
    ids=["locked", "last-spare-attempt", "login-flow-not-spoken"],
)
def test_a_login_that_cannot_work_is_refused_before_the_password_is_asked(
    lan: HuaweiFake,
    prompt: Prompt,
    capsys: pytest.CaptureFixture[str],
    setup: dict[str, int | bool],
    code: int,
    words: str,
) -> None:
    for name, value in setup.items():
        setattr(lan, name, value)
    assert cli.main(ARGV) == code
    assert words in capsys.readouterr().err
    assert prompt.asked == []  # nobody typed a password for nothing
    assert lan.logins == 0 and lan.token_requests == 0
    assert saved() == OLD_ENTRY


def test_the_saved_driver_of_the_old_device_does_not_outvote_what_answers(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--host", HOST, "--json"]) == 0  # no --driver, no --user
    out, err = capsys.readouterr()
    assert f"{HOST} is a Huawei HG8145X6-X0 (driver huawei_hg8xxx); credentials.json had " in err
    assert "ubee_evw32c for this address, which was another device" in err
    result = json.loads(out)
    assert (result["driver"], result["user"]) == ("huawei_hg8xxx", "root")  # not the Ubee's admin
    assert result["replaced"] == {"driver": "ubee_evw32c", "username": "admin"}
    assert saved() == ("huawei_hg8xxx", "root", "secret")


def test_the_text_says_what_it_replaced(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    out = capsys.readouterr().out
    assert "replaced the login saved for this address (ubee_evw32c, user admin)" in out


def test_saving_only_a_non_default_router_does_not_target_it_implicitly(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.remove(HOST)
    assert cli.main([*ARGV, "--no-default"]) == 0
    assert saved() == ("huawei_hg8xxx", "root", "secret")
    assert credentials.default_host() == ""


def test_logging_in_again_as_the_same_device_replaces_nothing(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(HOST, "huawei_hg8xxx", "root", "older")
    assert cli.main([*ARGV, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["replaced"] is None
    assert saved() == ("huawei_hg8xxx", "root", "secret")


@pytest.mark.parametrize(
    ("flag", "source"),
    [(["--driver", "ubee_evw32c"], "--driver"), ([], "ROUTER_CLI_DRIVER")],
    ids=["flag", "environment"],
)
def test_a_driver_the_user_named_that_does_not_answer_is_refused(
    lan: HuaweiFake,
    prompt: Prompt,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag: list[str],
    source: str,
) -> None:
    if not flag:
        monkeypatch.setenv("ROUTER_CLI_DRIVER", "ubee_evw32c")
    assert cli.main(["login", "--host", HOST, *flag]) == 2
    err = capsys.readouterr().err
    assert f"{HOST} is a Huawei HG8145X6-X0 (driver huawei_hg8xxx), not ubee_evw32c" in err
    assert f"use --driver huawei_hg8xxx (or drop {source} to auto-detect)" in err
    assert prompt.asked == [] and lan.logins == 0
    assert saved() == OLD_ENTRY


def test_a_wrong_password_is_tried_once_and_nothing_is_stored(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.reply = "wrong"
    assert cli.main(ARGV) == 8
    err = capsys.readouterr().err
    assert "the Huawei gateway rejected the login" in err and "1 of 3 bad attempts" in err
    assert "nothing was stored" in err
    assert lan.logins == 1 and lan.logouts == 0  # once; and it never opened a session
    assert saved() == OLD_ENTRY


def test_the_second_wrong_password_is_the_last_one_it_will_send(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.reply = "wrong"
    assert cli.main(ARGV) == 8  # 1 of 3
    assert cli.main(ARGV) == 8  # 2 of 3
    capsys.readouterr()
    assert cli.main(ARGV) == 8  # refused up front: one more failure would lock the box
    assert "nearly locked" in capsys.readouterr().err
    assert lan.logins == 2 and len(prompt.asked) == 2


def test_the_password_comes_from_stdin_when_asked_to(
    lan: HuaweiFake, prompt: Prompt, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("piped\r\n"))
    lan.password = "piped"
    assert cli.main([*ARGV, "--password-stdin"]) == 0
    assert prompt.asked == [] and saved() == ("huawei_hg8xxx", "root", "piped")


def test_an_empty_password_is_not_sent(
    lan: HuaweiFake, prompt: Prompt, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main([*ARGV, "--password-stdin"]) == 2
    assert lan.logins == 0 and lan.token_requests == 0


def test_a_terminal_that_cannot_hide_the_password_is_an_error(
    lan: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def echoing(prompt: str) -> str:
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
        return "typed"

    monkeypatch.setattr(getpass, "getpass", echoing)
    assert cli.main(ARGV) == 2
    err = capsys.readouterr().err
    assert "this terminal would show it as you type" in err and "--password-stdin" in err
    assert lan.logins == 0 and saved() == OLD_ENTRY


def test_end_of_input_at_the_prompt_is_a_message_not_a_traceback(
    lan: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def closed(prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr(getpass, "getpass", closed)
    assert cli.main(ARGV) == 2
    assert "no password was entered" in capsys.readouterr().err
    assert lan.logins == 0


def test_an_unreachable_host_is_a_network_error_before_any_prompt(
    lan: HuaweiFake,
    prompt: Prompt,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def down(path: str) -> str:
        raise NetworkError(what=f"could not reach {HOST}", why="timed out", how="check the cable")

    monkeypatch.setattr(lan, "get", down)
    assert cli.main(["login", "--host", HOST]) == 7
    assert "could not reach" in capsys.readouterr().err and prompt.asked == []


# ── the sequence the owner runs ──────────────────────────────────────────────
def test_login_then_doctor_status_and_uptime_all_work_from_what_login_stored(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    def run(*argv: str) -> tuple[int, str]:
        code = cli.main(list(argv))
        return code, capsys.readouterr().out

    assert run("login", "--driver", "huawei_hg8xxx", "--host", HOST, "--user", "root")[0] == 0

    code, out = run("doctor", "--json")
    report = json.loads(out)
    assert code == 0 and report["ok"] is True
    rows = {c["check"]: c for c in report["checks"] if c["section"] == "router"}
    assert rows["driver"]["ok"] is True and rows["session"]["ok"] is True
    assert "HG8145X6-X0" in rows["model"]["detail"]

    code, out = run("status", "--json")
    status = json.loads(out)
    assert code == 0 and status["router"]["driver"] == "huawei_hg8xxx"
    assert status["uptime_s"] == 93784 and status["extra"]["optical"]["link"] == "ok"

    code, out = run("uptime", "--record", "--json")
    reading = json.loads(out)
    assert code == 0 and (reading["uptime_s"], reading["recorded"]) == (93784, True)

    # every command opened its own session and closed it; nothing but reads and the login
    assert lan.logins == lan.logouts == 4
    assert {r.kind for r in lan.sent} <= {"login", "logout", "read"}


def test_status_before_login_never_sends_the_old_password_to_the_new_box(
    lan: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    # an entry saved for the Ubee, a Huawei at the address, a command run too early
    assert cli.main(["status", "--driver", "huawei_hg8xxx", "--user", "root"]) == 8
    err = capsys.readouterr().err
    assert "no active admin session on the Huawei gateway" in err
    assert "router login --driver huawei_hg8xxx --host 192.168.0.1" in err
    assert lan.logins == 0  # the Ubee's password was not tried


# ── any command, run with the old device's driver ────────────────────────────
def test_a_command_run_with_the_saved_driver_of_the_old_device_ends_in_the_doctors_diagnosis(
    lan: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    # The saved Ubee driver is rejected before any of its pages can be requested.
    assert cli.main(["status"]) == 10
    err = capsys.readouterr().err
    assert (
        "router: ubee_evw32c is saved for this host in credentials.json, but 192.168.0.1 is a "
        "Huawei HG8145X6-X0 (driver huawei_hg8xxx)"
    ) in err
    assert "fix:  run `router login --driver huawei_hg8xxx --host 192.168.0.1 --user root`" in err
    assert "GET-only probe identified a different router family" in err
    assert lan.sent == [] and lan.logins == 0  # reads only: no login was sent to the new box


def test_explicit_openwrt_still_reads_a_router_without_a_recognizable_web_page(
    lan: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = UbusFake(
        {
            ("system", "board"): lambda args: {"model": "Example OpenWrt"},
            ("system", "info"): lambda args: {"uptime": 5},
            ("network.interface", "dump"): lambda args: {"interface": []},
        }
    )
    monkeypatch.setattr(fake, "get", lambda path: "no web UI")
    monkeypatch.setattr(_common, "HttpTransport", lambda base, timeout=8.0: fake)
    credentials.store(HOST, "openwrt", "root", "secret")
    assert cli.main(["status", "--host", HOST]) == 8
    assert fake.calls == []
    assert "--driver openwrt" in capsys.readouterr().err

    assert cli.main(["status", "--host", HOST, "--driver", "openwrt", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["router"]["model"] == "Example OpenWrt"
    assert sum((obj, method) == ("session", "login") for obj, method, _ in fake.calls) == 1

    credentials.store(HOST, "", "root", "secret")
    fake.calls.clear()
    assert cli.main(["status", "--host", HOST, "--driver", "openwrt"]) == 8
    capsys.readouterr()
    assert fake.calls == []


def test_replaced_openwrt_password_is_never_sent(
    lan: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(HOST, "openwrt", "root", "retired-fixture-password")
    assert cli.main(["status", "--host", HOST]) == 10
    assert "huawei_hg8xxx" in capsys.readouterr().err
    assert not [request for request in lan.sent if request.method == "POST"]


@pytest.mark.parametrize(
    ("flag", "fix"),
    [
        (
            ["--driver", "ubee_evw32c"],
            "drop --driver to auto-detect, or use --driver huawei_hg8xxx",
        ),
        ([], "unset ROUTER_CLI_DRIVER, or set it to huawei_hg8xxx"),
    ],
    ids=["flag", "environment"],
)
def test_a_driver_named_on_the_command_line_or_in_the_environment_gets_its_own_fix(
    lan: HuaweiFake,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flag: list[str],
    fix: str,
) -> None:
    if not flag:
        monkeypatch.setenv("ROUTER_CLI_DRIVER", "ubee_evw32c")
    assert cli.main(["devices", *flag]) == 10
    err = capsys.readouterr().err
    assert "is a Huawei HG8145X6-X0 (driver huawei_hg8xxx)" in err and f"fix:  {fix}" in err


def test_a_failure_of_the_driver_that_does_answer_is_shown_as_it_is(
    lan: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(HOST, "huawei_hg8xxx", "root", "secret")
    lan.overrides["/html/ssmp/deviceinfo/deviceinfo.asp"] = RouterError(
        what="the device page is not the documented one", why="no table", how="report it"
    )
    assert cli.main(["status"]) == 10
    err = capsys.readouterr().err
    assert "the device page is not the documented one" in err
    assert "is saved for this host" not in err


def test_an_unreachable_host_is_not_reported_as_a_driver_mismatch(
    lan: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def down(*_: object) -> None:
        raise NetworkError(what=f"could not reach {HOST}", why="timed out", how="check the cable")

    monkeypatch.setattr(_common.drivers, "detect", down)
    assert cli.main(["status"]) == 7
    err = capsys.readouterr().err
    assert "timed out" in err and "is saved for this host" not in err
    assert not lan.sent
