"""`router login` against one router (``--host``): a Huawei ONT answers at the gateway address.
The command must look before it asks, never ask for a password it will not send, refuse to
guess a driver the host does not answer to, report where host and driver came from, never use a
stored driver the probe contradicts, and leave the stored login alone unless the new one worked.
The last tests run the whole sequence the owner is told to run: login, doctor, status, uptime.
(Logging into every router on the LAN is ``test_login_all.py``.)"""

from __future__ import annotations

import getpass
import io
import json
import warnings

import pytest
from fakelan import FakeLan
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials
from router_cli._errors import NetworkError, RouterError
from router_cli.commands import _common, doctor

HOST = "192.168.0.1"
MAC = "02:00:00:00:01:01"  # the Huawei ONT's LAN MAC
ARGV = ["login", "--driver", "huawei", "--host", HOST, "--user", "root"]
OLD_ENTRY = ("ubee_evw32c", "admin", "old-ubee-pw")  # a login stored for this MAC naming a Ubee


class Prompt:
    """Stands in for getpass: records what it was asked, answers with ``reply``."""

    def __init__(self) -> None:
        self.reply = "secret"
        self.replies: list[str] = []
        self.asked: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.asked.append(prompt)
        return self.replies.pop(0) if self.replies else self.reply


@pytest.fixture
def lan(monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan) -> HuaweiFake:
    """A Huawei ONT answering at the gateway address (nothing stored yet)."""
    fake = HuaweiFake()
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    return fake


@pytest.fixture
def old(lan: HuaweiFake) -> HuaweiFake:
    """... and credentials.json holds a Ubee login for this very MAC (a hand edit)."""
    credentials.store(MAC, *OLD_ENTRY)
    return lan


@pytest.fixture
def prompt(monkeypatch: pytest.MonkeyPatch) -> Prompt:
    answer = Prompt()
    monkeypatch.setattr(getpass, "getpass", answer)
    return answer


def saved() -> tuple[str, str, str]:
    entry = credentials.entry(MAC)
    assert entry is not None
    return entry.driver, entry.username, entry.password


def test_it_looks_at_the_gateway_before_it_asks_for_the_password(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    out, err = capsys.readouterr()
    assert (
        "Huawei HG8145X6-6Te: the gateway locks its login after 3 bad attempts (0 so far); "
        "router-cli tries each password once and asks again after a rejection only while it "
        "will not spend the last spare attempt"
    ) in err
    assert prompt.asked == [f"password for root@{HOST} (huawei_hg8xxx): "]
    assert f"{HOST}: host from --host; driver huawei_hg8xxx from --driver" in err
    assert "logged in to 192.168.0.1 as root" in out
    assert "next: `router doctor`" in out
    assert saved() == ("huawei_hg8xxx", "root", "secret")
    assert (lan.logins, lan.logouts) == (1, 1)  # the session that proved it was closed again


def test_a_login_goes_to_the_https_address_the_probes_were_upgraded_to(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, prompt: Prompt
) -> None:
    class Upgrading(HuaweiFake):
        """Redirects http to https at the first look, as ``HttpTransport`` does."""

        def get(self, path: str) -> str:
            self.base_url = self.base_url.replace("http://", "https://")
            return super().get(path)

    fakelan.add(HOST, MAC, Upgrading())
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    assert cli.main(ARGV) == 0
    assert fakelan.bases[0] == f"http://{HOST}"  # what was typed: the look
    assert fakelan.bases[1:] and all(b == f"https://{HOST}" for b in fakelan.bases[1:])
    entry = credentials.entry(MAC)
    assert entry is not None and entry.scheme == "https"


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
    assert credentials.entry(MAC) is None


def test_a_stored_driver_the_probe_contradicts_is_reported_and_not_used(
    old: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--host", HOST, "--json"]) == 0  # no --driver, no --user
    out, err = capsys.readouterr()
    assert f"{HOST} is a Huawei HG8145X6-6Te (driver huawei_hg8xxx); the login stored for " in err
    assert "names ubee_evw32c, which the probe contradicts: not used" in err
    assert f"{HOST}: host from --host; driver huawei_hg8xxx from the GET-only probe" in err
    result = json.loads(out)
    assert (result["driver"], result["user"]) == ("huawei_hg8xxx", "root")  # not the Ubee's admin
    assert result["mac"] == MAC and result["status"] == "stored"
    assert saved() == ("huawei_hg8xxx", "root", "secret")


def test_the_text_says_where_it_stored_the_password(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(ARGV) == 0
    out = capsys.readouterr().out
    assert "password stored in file" in out and "mode 0600" in out


def test_a_stored_login_is_never_sent_unless_asked(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "older", name="ont")
    assert cli.main(ARGV) == 0
    assert "login already stored; no login was sent" in capsys.readouterr().out
    assert prompt.asked == []
    assert (lan.logins, lan.token_requests, len(lan.sent)) == (0, 0, 0)  # not a single login
    assert saved() == ("huawei_hg8xxx", "root", "older")


def test_a_successful_login_removes_the_stale_entry_at_that_address(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.load_file()
    data["stale"][f"http://{HOST}:8080/"] = {
        "driver": "ubee_evw32c",
        "username": "admin",
        "password": "old-ubee-pw",
        "reason": "192.168.0.1 answers as a Huawei, not ubee_evw32c",
    }
    credentials.save_file(data)
    assert cli.main(ARGV) == 0
    out, err = capsys.readouterr()
    assert credentials.load_file()["stale"] == {}
    assert "ubee" not in (out + err).lower() and "stale" not in (out + err).lower()
    assert lan.logins == 1 and saved() == ("huawei_hg8xxx", "root", "secret")


def test_check_tries_the_stored_login_once_and_asks_again_when_it_is_rejected(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "older", name="ont")
    assert cli.main([*ARGV, "--check", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["status"] == "stored"
    assert "the stored login is not accepted any more" in captured.err
    assert saved() == ("huawei_hg8xxx", "root", "secret")
    entry = credentials.entry(MAC)
    assert entry is not None and entry.name == "ont"  # the name the user knows it by is kept
    assert lan.logins == 2  # the check, then the typed password


def test_check_leaves_a_working_stored_login_alone(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "secret", name="ont")
    assert cli.main([*ARGV, "--check"]) == 0
    assert "the stored login still works; left as it is" in capsys.readouterr().out
    assert prompt.asked == [] and lan.logins == 1


def test_refresh_and_stdin_replace_a_stored_login_without_trying_it_first(
    lan: HuaweiFake, prompt: Prompt, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "older", name="ont")
    assert cli.main([*ARGV, "--refresh"]) == 0
    assert len(prompt.asked) == 1 and lan.logins == 1  # only the typed password was sent
    credentials.store(MAC, "huawei_hg8xxx", "root", "older", name="ont")
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main([*ARGV, "--password-stdin"]) == 0
    assert lan.logins == 2 and saved()[2] == "secret"


@pytest.mark.parametrize(
    ("flag", "source"),
    [(["--driver", "ubee_evw32c"], "--driver"), ([], "ROUTER_CLI_DRIVER")],
    ids=["flag", "environment"],
)
def test_a_driver_the_user_named_that_does_not_answer_is_refused(
    old: HuaweiFake,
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
    assert f"{HOST} is a Huawei HG8145X6-6Te (driver huawei_hg8xxx), not ubee_evw32c" in err
    assert f"use --driver huawei_hg8xxx (or drop {source} to auto-detect)" in err
    assert prompt.asked == [] and old.logins == 0
    assert saved() == OLD_ENTRY


def test_a_wrong_password_is_asked_again_until_the_last_spare_attempt(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.reply = "wrong"
    assert cli.main(ARGV) == 8
    err = capsys.readouterr().err
    assert err.count("the Huawei gateway rejected the login") == 2
    assert "1 of 3 bad attempts" in err and "2 of 3 bad attempts" in err
    assert "nearly locked" in err and "nothing was stored" in err
    assert err.count("asking again") == 1  # only when preflight allows the next prompt
    assert lan.logins == 2 and lan.logouts == 0 and lan.bad_attempts == 2
    assert len(prompt.asked) == 2 and prompt.asked[0] == prompt.asked[1]
    assert credentials.entry(MAC) is None


def test_a_wrong_typed_password_is_asked_again_for_the_same_router(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.replies = ["wrong", "secret"]
    assert cli.main(ARGV) == 0
    out, err = capsys.readouterr()
    assert "the password was not accepted" in err and "asking again" in err
    assert len(prompt.asked) == 2 and prompt.asked[0] == prompt.asked[1]
    assert lan.logins == 2 and lan.logouts == 1
    assert "stored: logged in to 192.168.0.1 as root" in out
    assert saved() == ("huawei_hg8xxx", "root", "secret")


def test_a_wrong_password_leaves_the_lockout_boundary_for_the_next_run(
    lan: HuaweiFake, prompt: Prompt, capsys: pytest.CaptureFixture[str]
) -> None:
    prompt.replies = ["wrong", "wrong"]
    assert cli.main(ARGV) == 8
    assert "nearly locked" in capsys.readouterr().err
    assert lan.logins == 2 and lan.bad_attempts == 2 and len(prompt.asked) == 2
    assert cli.main(ARGV) == 8  # refused up front: one more failure would lock the box
    err = capsys.readouterr().err
    assert "nearly locked" in err and "2 of 3 bad attempts" in err
    assert lan.logins == 2 and len(prompt.asked) == 2


def test_the_password_comes_from_stdin_when_asked_to(
    lan: HuaweiFake, prompt: Prompt, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("piped\r\n"))
    lan.password = "piped"
    assert cli.main([*ARGV, "--password-stdin"]) == 0
    assert prompt.asked == [] and saved() == ("huawei_hg8xxx", "root", "piped")


def test_a_wrong_stdin_password_is_not_read_or_sent_again(
    lan: HuaweiFake,
    prompt: Prompt,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\nsecret\n"))
    assert cli.main([*ARGV, "--password-stdin"]) == 8
    err = capsys.readouterr().err
    assert lan.logins == 1 and lan.bad_attempts == 1 and prompt.asked == []
    assert "nothing was stored" in err and credentials.entry(MAC) is None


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
    assert lan.logins == 0 and credentials.entry(MAC) is None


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
    assert "HG8145X6-6Te" in rows["model"]["detail"]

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
def test_a_command_run_with_a_stored_driver_the_box_contradicts_ends_in_the_doctors_diagnosis(
    old: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    # credentials.json names the Ubee for this MAC; the Ubee's pages answer 403 on a Huawei
    assert cli.main(["status"]) == 10
    err = capsys.readouterr().err
    lan = old
    assert (
        "router: ubee_evw32c is stored for this router in credentials.json, but 192.168.0.1 is a "
        "Huawei HG8145X6-6Te (driver huawei_hg8xxx)"
    ) in err
    assert "fix:  run `router login --driver huawei_hg8xxx --host 192.168.0.1 --user root`" in err
    assert "the stored credential belongs to the old device and was not tried" in err
    assert lan.sent == [] and lan.logins == 0  # reads only: no login was sent to the new box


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
    assert "is a Huawei HG8145X6-6Te (driver huawei_hg8xxx)" in err and f"fix:  {fix}" in err


def test_a_failure_of_the_driver_that_does_answer_is_shown_as_it_is(
    lan: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(MAC, "huawei_hg8xxx", "root", "secret")
    lan.overrides["/html/ssmp/deviceinfo/deviceinfo.asp"] = RouterError(
        what="the device page is not the documented one", why="no table", how="report it"
    )
    assert cli.main(["status"]) == 10
    err = capsys.readouterr().err
    assert "the device page is not the documented one" in err
    assert "is saved for this host" not in err


def test_a_host_that_stops_answering_during_the_look_keeps_the_original_error(
    old: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    asked = 0

    def down_after_the_first_look(*_: object) -> tuple[str, str]:
        nonlocal asked
        asked += 1
        if asked == 1:  # the guard before the stored login: it is told what it was saved for
            return "ubee_evw32c", "EVW32C"
        raise NetworkError(what=f"could not reach {HOST}", why="timed out", how="check the cable")

    monkeypatch.setattr(_common.drivers, "detect", down_after_the_first_look)
    assert cli.main(["status"]) == 10
    err = capsys.readouterr().err
    assert "HTTP 403" in err and "is saved for this host" not in err
