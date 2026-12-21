"""ASUSWRT driver: login hygiene (one new login per run, sessions a failed login may have
opened, the lock warning, no flow downgrade), the checks around a DHCP write (read-back, form,
LAN) and the unknown-vs-disabled enable flag. Same synthetic router as ``test_asuswrt.py``."""

from __future__ import annotations

import json
from typing import Any

import pytest
from asus_fakes import SESSION_VALUE, AsusFake
from fakelan import FakeLan
from helpers import creds

from router_cli import cli, credentials
from router_cli._errors import NetworkError, NotLoggedInError, RouterError
from router_cli.drivers.asuswrt import AsusWRT
from router_cli.drivers.base import execute
from router_cli.http import HttpRequest


def driver_for(fake: AsusFake, password: str = "secret") -> AsusWRT:
    return AsusWRT(fake, creds("admin", password))


def _watch(fake: AsusFake, path: str = "", after: Any = None) -> list[dict[str, str]]:
    """Wrap the fake: ``after(answer)`` replaces the answer to ``path`` (once the fake has
    processed it), and the cookies the client held at each Logout are returned."""
    logouts: list[dict[str, str]] = []
    original = fake.send

    def send(request: HttpRequest) -> str:
        if request.path == "/Logout.asp":
            logouts.append({c.name: c.value for c in fake.cookies})
        answer = original(request)
        return after(answer) if after and request.path == path else answer

    fake.send = send  # type: ignore[method-assign]
    return logouts


# ── names on older firmware are not part of the list the router echoes back ──────────────────
def test_updating_a_named_reservation_on_older_firmware_reads_back_as_applied() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = "&#6002:00:00:00:02:01&#62192.168.0.50"
    fake.nvram["dhcp_hostnames"] = "&#6002:00:00:00:02:01&#62printer"
    fake.dhcp_template = fake.dhcp_template.replace(
        "dhcp_staticlist_col[3]",
        "dhcp_staticlist_col[2]",  # an older page: no name column
    )
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:01", "192.168.0.52", "camera")
    execute(plan, fake)  # the router took it; the name lives in dhcp_hostnames, which we keep
    assert [(r.mac, r.ip, r.name) for r in driver.reservations()] == [
        ("02:00:00:00:02:01", "192.168.0.52", "printer")  # the router kept the name it had
    ]


def test_an_apply_that_clears_the_names_of_untouched_rows_is_caught() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = (
        "&#6002:00:00:00:02:01&#62192.168.0.50&#6002:00:00:00:02:02&#62192.168.0.51"
    )
    fake.nvram["dhcp_hostnames"] = "&#6002:00:00:00:02:01&#62printer&#6002:00:00:00:02:02&#62nas"
    fake.dhcp_template = fake.dhcp_template.replace(
        "dhcp_staticlist_col[3]", "dhcp_staticlist_col[2]"
    )
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:01", "192.168.0.52", None)
    original = fake.send

    def clear_names(request: HttpRequest) -> str:
        out = original(request)
        if request.path == "/start_apply.htm":
            fake.nvram["dhcp_hostnames"] = ""
        return out

    fake.send = clear_names  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="did not apply"):
        execute(plan, fake)


# ── the read-back is parsed as strictly as the list a write starts from ──────────────────────
def test_a_corrupt_row_in_the_read_back_is_not_an_applied_change() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    original = fake.send

    def corrupt_after_apply(request: HttpRequest) -> str:
        out = original(request)
        if request.path == "/start_apply.htm":
            fake.nvram["dhcp_staticlist"] += "&#60garbled-row&#62192.168.0.77"
        return out

    fake.send = corrupt_after_apply  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="did not apply") as err:
        execute(plan, fake)
    assert "unreadable" in err.value.why


# ── one new login per run, however many reads ────────────────────────────────────────────────
def test_successive_reads_share_one_new_login() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.expire()
    assert driver.uptime_s() == 12345  # the one new login of this run
    fake.expire()
    with pytest.raises(NotLoggedInError):
        driver.devices()  # the second loss is reported, not answered with a third login
    with pytest.raises(NotLoggedInError):
        driver.info()
    assert fake.logins == 2


# ── a login answer that is cut short does not leave an admin session behind ─────────────────
def test_a_cut_answer_that_carried_a_whole_token_signs_the_session_out() -> None:
    fake = AsusFake()
    original = fake._login

    def cut(right: bool) -> str:
        answer = original(right)
        fake.cookies.clear()  # the client never saw a cookie, only the body
        return answer[:-1]  # {"asus_token": "FAKE-SESSION"  (no closing brace)

    fake._login = cut  # type: ignore[method-assign]
    logouts = _watch(fake)
    driver = driver_for(fake)
    with pytest.raises(NotLoggedInError, match="cut short"):
        driver.login("admin", "secret")
    assert fake.logouts == 1 and logouts == [{"asus_token": SESSION_VALUE}]
    assert not driver.session_active()


def test_a_connection_lost_after_the_router_opened_a_session_signs_it_out() -> None:
    fake = AsusFake()

    def lose(answer: str) -> str:
        raise NetworkError(what="could not reach", why="connection reset", how="")

    logouts = _watch(fake, "/login_v2.cgi", lose)
    driver = driver_for(fake)
    with pytest.raises(NetworkError):
        driver.login("admin", "secret")
    assert fake.logouts == 1 and logouts == [{"asus_token": SESSION_VALUE}]


# ── the LAN the plan was checked against is the LAN at apply time ────────────────────────────
@pytest.mark.parametrize(
    "change", [("lan_netmask", "255.255.255.128"), ("lan_ipaddr", "192.168.5.1")]
)
def test_a_lan_change_since_the_plan_is_not_applied(change: tuple[str, str]) -> None:
    fake = AsusFake()
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.200", None)
    fake.nvram[change[0]] = change[1]  # the page's own copy of the field is unchanged
    with pytest.raises(RouterError, match="changed since this plan"):
        execute(plan, fake)
    assert fake.applied == []


# ── the lock warning of the login page ───────────────────────────────────────────────────────
@pytest.mark.parametrize("warning", [True, "true", 1, "1", "maybe", [], {"a": 1}, None])
def test_a_lock_warning_in_any_spelling_blocks_the_login(warning: Any) -> None:
    fake = AsusFake(page_state={"last_time_lock_warning": warning})
    driver = driver_for(fake)
    with pytest.raises(NotLoggedInError):
        driver.preflight()
    with pytest.raises(NotLoggedInError):
        driver.login("admin", "secret")
    assert fake.sent == [] and fake.logins == 0


@pytest.mark.parametrize("warning", [False, 0, "0", ""])
def test_no_lock_warning_does_not_block_the_login(warning: Any) -> None:
    fake = AsusFake(page_state={"last_time_lock_warning": warning})
    driver_for(fake).login("admin", "secret")
    assert fake.logins == 1


# ── an enable flag that is neither 0 nor 1 is unknown, not "off" ─────────────────────────────
@pytest.mark.parametrize("flag", ["", "2", "on"])
def test_leases_do_not_call_reservations_disabled_when_the_flag_is_unreadable(flag: str) -> None:
    fake = AsusFake()
    fake.nvram["dhcp_static_x"] = flag
    driver = driver_for(fake)
    with pytest.raises(RouterError) as err:
        driver.leases()
    assert "dhcp_static_x" in err.value.why
    assert len(driver.reservations()) == 2  # the list itself is still readable


@pytest.mark.parametrize("flag", ["", "2", "on"])
def test_leases_reserved_lists_the_reservations_when_the_enable_flag_is_unreadable(
    flag: str, monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    """``router leases --reserved`` asks only for the reservations: the flag that makes
    ``leases()`` refuse must not stop it (``router leases`` itself still fails)."""
    fake = AsusFake()
    fake.base_url = "http://192.168.0.1"
    fake.nvram["dhcp_static_x"] = flag
    fakelan.add("192.168.0.1", "02:00:00:00:0c:01", fake)
    fakelan.gateway_ip = "192.168.0.1"
    credentials.store("02:00:00:00:0c:01", "asuswrt", "admin", "secret")
    assert cli.main(["leases", "--reserved", "--json"]) == 0
    captured = capsys.readouterr()
    rows = json.loads(captured.out)
    assert len(rows) == 2 and {row["kind"] for row in rows} == {"reservation"}
    assert "lease table could not be read" in captured.err
    assert cli.main(["leases", "--json"]) == 10  # the full list needs the flag it cannot read


# ── a form that would not submit the list is not rewritten ───────────────────────────────────
@pytest.mark.parametrize("control", ["dhcp_staticlist", "action_script", "action_wait"])
def test_a_disabled_control_the_plan_must_set_blocks_the_write(control: str) -> None:
    fake = AsusFake()
    template = fake.dhcp_template
    assert f'name="{control}"' in template
    start = template.index(f'name="{control}"')
    tag_end = template.index(">", start)
    fake.dhcp_template = template[:tag_end] + " disabled" + template[tag_end:]
    with pytest.raises(RouterError, match="cannot carry"):
        driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)


# ── the login flow is not downgraded within a run ────────────────────────────────────────────
def test_a_login_page_that_now_offers_the_legacy_flow_is_not_logged_in_to() -> None:
    fake = AsusFake(flow="v2")
    driver = driver_for(fake)
    driver.preflight()  # the page offered the nonce-based flow
    fake.flow = "legacy"  # now another answer comes from the same address
    sent_before = len(fake.sent)
    with pytest.raises(NotLoggedInError, match="weaker"):
        driver.login("admin", "secret")
    assert fake.logins == 0 and len(fake.sent) == sent_before


def test_the_legacy_page_is_fine_when_it_is_the_only_one_seen() -> None:
    fake = AsusFake(flow="legacy")
    driver = driver_for(fake)
    driver.preflight()
    driver.login("admin", "secret")
    assert fake.logins == 1


# ── the one replacement login also covers a loss right after the login's own proof read ─────
def test_a_session_lost_on_the_first_real_read_is_replaced_once() -> None:
    fake = AsusFake()
    original = fake._hook
    calls: list[str] = []

    def lose_the_first_real_read(hook: str) -> str:
        calls.append(hook)
        if len(calls) == 2:  # call 1 is the login's own proof read
            fake.expire()
            return '{"error_status": "2"}'
        return original(hook)

    fake._hook = lose_the_first_real_read  # type: ignore[method-assign]
    driver = driver_for(fake)
    assert driver.info().model == "RT-AX00"
    assert fake.logins == 2
    assert driver.uptime_s() == 12345  # and the run is now back to a working session


# ── a login whose proof read fails does not leave its session behind ─────────────────────────
def test_a_failed_proof_read_signs_the_new_session_out() -> None:
    fake = AsusFake()
    original = fake.send

    def drop_the_proof(request: HttpRequest) -> str:
        if request.path == "/appGet.cgi" and dict(request.fields).get("hook") == "uptime()":
            raise NetworkError(what="could not reach", why="timed out", how="")
        return original(request)

    fake.send = drop_the_proof  # type: ignore[method-assign]
    driver = driver_for(fake)
    with pytest.raises(NetworkError):
        driver.login("admin", "secret")
    assert fake.logouts == 1 and not driver.session_active()


# ── the apply is held back when the form no longer submits what the plan submits ─────────────
@pytest.mark.parametrize("control", ["dhcp_staticlist", "action_script"])
def test_a_planned_control_that_became_disabled_since_the_plan_is_not_posted(control: str) -> None:
    fake = AsusFake()
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    template = fake.dhcp_template
    start = template.index(f'name="{control}"')
    tag_end = template.index(">", start)
    fake.dhcp_template = template[:tag_end] + " disabled" + template[tag_end:]
    with pytest.raises(RouterError, match="changed since this plan"):
        execute(plan, fake)
    assert fake.applied == []


# ── the replacement login also covers a cookie the client lost ───────────────────────────────
def test_a_cookie_the_client_no_longer_holds_gets_the_one_replacement_login() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.cookies.clear()  # e.g. an answer that expired the cookie
    assert driver.uptime_s() == 12345
    fake.cookies.clear()
    with pytest.raises(NotLoggedInError):
        driver.devices()
    assert fake.logins == 2


# ── a row added while the form page loads is part of the plan ────────────────────────────────
def test_a_row_added_while_the_form_loads_is_not_dropped_by_the_plan() -> None:
    fake = AsusFake()
    original = fake.dhcp_page

    def page_while_another_admin_adds_a_row() -> str:
        fake.nvram["dhcp_staticlist"] += "&#6002:00:00:00:02:0a&#62192.168.0.61&#62&#62other"
        return original()

    fake.dhcp_page = page_while_another_admin_adds_a_row  # type: ignore[method-assign]
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert "02:00:00:00:02:0A>192.168.0.61" in dict(plan.requests[0].fields)["dhcp_staticlist"]


# ── a session the proof read could not use is signed out, whatever the proof answered ───────
def test_a_proof_read_that_says_the_session_is_unknown_still_signs_it_out() -> None:
    fake = AsusFake()
    fake._hook = lambda hook: '{"error_status": "2"}'  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError):
        driver_for(fake).login("admin", "secret")
    assert fake.logouts == 1


# ── a write recovers a session the router ended before its first read ───────────────────────
def test_a_session_lost_before_the_plan_reads_the_form_is_replaced_once() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.expire()
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert fake.logins == 2
    execute(plan, fake)
    assert fake.logins == 2 and fake.applied


def test_a_session_lost_between_the_plan_and_the_apply_is_replaced_once() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    fake.expire()
    execute(plan, fake)
    assert fake.logins == 2 and fake.applied


# ── the replacement login is spent only when a password went out ─────────────────────────────
def test_a_refusal_before_the_password_does_not_spend_the_replacement_login() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.expire()
    fake.page_state["error_status"] = "9"  # another admin is signed in: nothing is sent
    with pytest.raises(NotLoggedInError):
        driver.uptime_s()
    assert fake.logins == 1
    fake.page_state["error_status"] = ""
    assert driver.uptime_s() == 12345  # the replacement is still there
    assert fake.logins == 2


# ── an apply that was sent but cannot be read back says so ───────────────────────────────────
def test_an_apply_whose_read_back_fails_says_it_was_sent() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.expire()
    driver.info()  # the run's one replacement login is spent
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    original = fake.send

    def lose_session_after_apply(request: HttpRequest) -> str:
        out = original(request)
        if request.path == "/start_apply.htm":
            fake.expire()
            fake.cookies.clear()
        return out

    fake.send = lose_session_after_apply  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="sent but could not be read back"):
        execute(plan, fake)
    assert fake.applied
