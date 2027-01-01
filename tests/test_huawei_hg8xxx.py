"""Huawei HG8xxx: the login page, detection, the login flow, the reads and the safety rules —
against a synthetic gateway (``huawei_fakes``). Nothing here touches a network."""

from __future__ import annotations

import argparse
import base64
import json
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from helpers import UbeeFake, UbusFake, creds, ubee_page
from huawei_fakes import BASE, HuaweiFake, fixture, login_page

from router_cli import cli, credentials, drivers
from router_cli._errors import (
    NetworkError,
    NotLoggedInError,
    RouterError,
    SafetyError,
    UnsupportedError,
)
from router_cli.commands import _common
from router_cli.drivers import huawei_hg8xxx as H
from router_cli.drivers.base import Capability
from router_cli.drivers.huawei_hg8xxx import HuaweiHG8xxx, parse_data_page, parse_login_page
from router_cli.http import HttpRequest, HttpTransport, check_path, render_requests

PASSWORD_B64 = "c2VjcmV0"  # base64("secret"): what the login form carries


def driver_for(fake: HuaweiFake, user: str = "root", password: str = "secret") -> HuaweiHG8xxx:
    return HuaweiHG8xxx(fake, creds(user, password))


# ── the unauthenticated login page ───────────────────────────────────────────
def test_login_page_of_a_real_shaped_hg8145x6() -> None:
    page = parse_login_page(fixture("login.asp"))
    assert page is not None
    # the firmware writes a hyphen in ProductName as \x2d: the model must be decoded
    assert (page.model, page.cfg_mode, page.language) == ("HG8145X6-X0", "SYN2", "english")
    assert (page.bad_attempts, page.attempt_limit, page.lock_left_s) == (0, 3, 0)
    assert not page.locked and page.attempts_left == 3 and page.unsupported_flow is None


@pytest.mark.parametrize(
    ("variables", "locked", "attempts_left"),
    [
        ({}, False, 3),
        ({"LoginTimes": "1", "LockLeftTime": "45"}, False, 2),  # a countdown alone is no lock
        ({"LoginTimes": "3", "LockLeftTime": "59"}, True, 0),
        ({"LoginTimes": "3", "LockLeftTime": "0"}, False, 0),  # the lock has run out
        ({"ModeCheckTimes": "3", "LockLeftTime": "10"}, True, 3),
        ({"FailStat": "1"}, True, 3),
    ],
)
def test_lock_follows_the_login_pages_own_rule(
    variables: dict[str, str], locked: bool, attempts_left: int
) -> None:
    page = parse_login_page(login_page(**variables))
    assert page is not None
    assert (page.locked, page.attempts_left) == (locked, attempts_left)


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"encrypted": True}, "encrypted login"),
        ({"useChallengeCode": "1"}, "verification code"),
        ({"checkDeviceSnFlag": "1"}, "serial number"),
        ({"CfgMode": "TOT"}, "verification code"),
        ({"CfgMode": "DVODACOM2WIFI"}, "PBKDF2"),
    ],
)
def test_login_flows_router_cli_does_not_speak_are_named(
    kwargs: dict[str, Any], reason: str
) -> None:
    page = parse_login_page(login_page(**kwargs))
    assert page is not None and reason in (page.unsupported_flow or "")


def test_a_hostile_language_value_never_reaches_the_cookie_or_form() -> None:
    page = parse_login_page(login_page(Var_LastLoginLang="english;path=/x"))
    assert page is not None and page.language == "english"
    assert (parse_login_page(login_page(Var_LastLoginLang="russian")) or page).language == "russian"


def test_other_pages_are_not_huawei() -> None:
    assert parse_login_page(ubee_page("login.asp")) is None
    assert parse_login_page('<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />') is None
    # a ProductName of the family is not enough without the login form ...
    assert parse_login_page("<script>var ProductName = 'HG8145V5';</script>") is None
    # ... and the form is not enough without a Huawei sign
    form = '<input id="txt_Username"><input id="txt_Password">'
    assert parse_login_page(form + "<script>var ProductName = 'AX3000';</script>") is None
    # the TLS-redirect page of newer firmware has no form: not recognised (documented)
    assert parse_login_page("<script>var SSLPort = '443'; var ProductName = 'HG8145X7';") is None


def test_a_firmware_that_hides_its_model_is_still_huawei() -> None:
    hidden = parse_login_page(login_page(ProductName=""))
    assert hidden is not None and hidden.model == ""
    assert HuaweiHG8xxx.probe(_Page(login_page(ProductName=""))) == "Huawei ONT"
    other = parse_login_page(login_page(ProductName="EG8145V5"))
    assert other is not None and other.model == "EG8145V5"


def test_the_password_is_encoded_the_way_the_login_page_does_it() -> None:
    assert H.js_base64("secret") == PASSWORD_B64
    assert H.js_base64("") == ""
    # a browser sends the low byte of every UTF-16 code unit: "é" is one byte, not UTF-8's two
    assert H.js_base64("pé") == base64.b64encode(b"p\xe9").decode()
    assert H.js_base64("a\U0001f600") == base64.b64encode(b"a\x3d\x00").decode()  # D83D DE00
    assert H.js_base64("lone\ud800") == base64.b64encode(b"lone\x00").decode()  # never a traceback


def test_js_strings_are_decoded() -> None:
    assert H.js_unescape(r"HG8145X6\x2dX0") == "HG8145X6-X0"
    assert H.js_unescape(r"caf\xc3\xa9 \'q\'") == "café 'q'"  # UTF-8 bytes written as \xNN
    assert H.js_unescape(r"caf\u00e9") == "café"
    assert H.js_unescape(r"caf\xe9") == "café"  # a lone Latin-1 byte is not UTF-8: kept as is


# ── data pages ───────────────────────────────────────────────────────────────
def test_rows_are_named_by_their_function_and_deduplicated_by_domain() -> None:
    page = parse_data_page(fixture("GetLanUserDevInfo.asp"))
    rows = page.rows["USERDevice"]
    assert len(rows) == 5  # the sixth row repeats a domain with a moved timer: kept once
    assert rows[1]["Time"] == "3600" and rows[0]["HostName"] == "synthetic-pc"


def test_code_that_builds_objects_is_not_data() -> None:
    page = parse_data_page('function T(a, b) {} new T(getValue("x"), "y"); new T("1", "2");')
    assert page.rows == {"T": [{"a": "1", "b": "2"}]}


def test_rows_in_a_form_that_cannot_be_read_are_an_error_not_an_empty_table() -> None:
    page = parse_data_page('function T(a) {} var x = new Array(new T(getValue("x")), null);')
    assert page.rows == {}
    with pytest.raises(RouterError) as exc:
        page.find("things", ("T",), ("a",))
    assert "cannot read" in exc.value.what
    # a table that is empty because it has no rows at all is still just empty
    assert (
        parse_data_page("function T(a) {} var x = new Array(null);").find("t", ("T",), ("a",)) == []
    )


def test_the_signature_may_live_on_another_page() -> None:
    page = parse_data_page('new T("1")', signatures="function T(a) {}")
    assert page.rows == {"T": [{"a": "1"}]}


def test_an_empty_table_is_fine_but_a_different_page_is_an_error() -> None:
    empty = parse_data_page("function USERDevice(IpAddr, MacAddr) {} var x = new Array(null);")
    assert empty.find("devices", ("USERDevice",), ("IpAddr", "MacAddr")) == []
    other = parse_data_page("<html>Hello</html>")
    with pytest.raises(RouterError) as exc:
        other.find("devices", ("USERDevice",), ("IpAddr", "MacAddr"))
    assert exc.value.exit_code == 10 and "devices" in exc.value.what


def test_a_renamed_record_is_found_by_its_fields() -> None:
    page = parse_data_page(
        'function stLanHost(IpAddr, MacAddr) {} new stLanHost("192.168.0.9", "m");'
    )
    (row,) = page.find("devices", ("USERDevice",), ("IpAddr", "MacAddr"))
    assert row == {"IpAddr": "192.168.0.9", "MacAddr": "m"}


# ── detection ────────────────────────────────────────────────────────────────
class _Page:
    """Serves a path -> text table; anything else is an HTTP 404."""

    def __init__(self, root: str = "", pages: dict[str, str] | None = None) -> None:
        self.base_url = BASE
        self.pages = {"/": root, **(pages or {})} if root else dict(pages or {})
        self.gets: list[str] = []

    def get(self, path: str) -> str:
        self.gets.append(path)
        if path not in self.pages:
            raise RouterError(what=f"GET {BASE}{path} answered HTTP 404", why="Not Found", how="")
        return self.pages[path]

    def send(self, request: HttpRequest) -> str:  # probes never send
        raise AssertionError("a probe must be GET-only")


def test_probe_names_the_model_and_is_get_only() -> None:
    fake = HuaweiFake()
    assert HuaweiHG8xxx.probe(fake) == "HG8145X6-X0"
    assert fake.gets == ["/"] and not fake.sent


def test_probe_ignores_what_is_not_a_huawei_login_page() -> None:
    assert HuaweiHG8xxx.probe(_Page()) is None  # HTTP 404
    assert HuaweiHG8xxx.probe(_Page("<html>router</html>")) is None


def test_an_unreachable_host_is_not_an_unknown_router() -> None:
    class Down(_Page):
        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach", why="", how="")

    with pytest.raises(NetworkError):
        drivers.detect(Down())


def test_detect_finds_huawei_behind_the_other_probes() -> None:
    # the Ubee probe asks for /RootDevice.xml and Xiaomi for init_info first: both 404/403 here
    assert drivers.detect(HuaweiFake()) == ("huawei_hg8xxx", "HG8145X6-X0")


def test_detect_precedence() -> None:
    huawei = fixture("login.asp")
    xml = "<root><modelName>EVW32C-0N</modelName></root>"
    luci = '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />'
    xiaomi = json.dumps({"model": "xiaomi.router.test", "displayName": "Synthetic Mesh"})
    init = "/cgi-bin/luci/api/xqsystem/init_info"
    assert drivers.detect(_Page(luci)) == ("openwrt", "OpenWrt")
    assert drivers.detect(UbeeFake()) == ("ubee_evw32c", "EVW32C-0N")
    assert drivers.detect(UbusFake({})) == ("openwrt", "OpenWrt")
    # a page that is Huawei's AND mentions LuCI belongs to Huawei: OpenWrt's probe is the loosest
    assert drivers.detect(_Page(huawei + "<!-- luci-static -->")) == (
        "huawei_hg8xxx",
        "HG8145X6-X0",
    )
    # the order of the registry is the precedence
    assert drivers.detect(_Page(huawei, {"/RootDevice.xml": xml}))[0] == "ubee_evw32c"  # type: ignore[index]
    assert drivers.detect(_Page(huawei, {init: xiaomi}))[0] == "miwifi"  # type: ignore[index]
    assert drivers.detect(_Page(luci, {init: xiaomi}))[0] == "miwifi"  # type: ignore[index]
    assert drivers.detect(_Page("<html>something else</html>")) is None


def test_hosts_are_asked_once_per_page() -> None:
    """Huawei and OpenWrt both probe "/": a gateway that hangs when polled must see one GET."""
    unknown = _Page("<html>something else</html>")
    assert drivers.detect(unknown) is None
    assert unknown.gets.count("/") == 1
    missing = _Page()  # "/" is an HTTP 404: remembered too
    assert drivers.detect(missing) is None
    assert missing.gets.count("/") == 1


def test_aliases_and_capabilities() -> None:
    for alias in ("huawei", "HG8145X6", "hg8xxx", "echolife"):
        assert drivers.get(alias) is HuaweiHG8xxx
    caps = HuaweiHG8xxx.capabilities
    assert {Capability.STATUS, Capability.DEVICES, Capability.LEASES, Capability.LOGIN} <= caps
    # honest: nothing here writes
    for write in (
        Capability.RESERVE,
        Capability.PORT_FORWARD_ADD,
        Capability.PASSWORD,
        Capability.REBOOT,
        Capability.LISTS,
        Capability.RAW,
    ):
        assert write not in caps


# ── the login flow ───────────────────────────────────────────────────────────
def test_login_is_token_then_base64_form_with_the_cookie_the_page_sets() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    assert driver.session_active() is False
    driver.login("root", "secret")
    assert driver.session_active() is True and fake.logins == 1
    token, login = fake.sent
    assert (token.method, token.path, token.kind) == ("POST", "/asp/GetRandCount.asp", "login")
    assert (login.method, login.path, login.kind) == ("POST", "/login.cgi", "login")
    assert dict(login.fields) == {
        "UserName": "root",
        "PassWord": PASSWORD_B64,
        "Language": "english",
        "x.X_HW_Token": "token1",  # the BOM in front of the token was stripped
    }
    assert ("Referer", BASE + "/") in login.headers
    assert fake.gets == ["/"]  # the login page was read once, before the token


def test_a_session_this_driver_opened_is_closed_by_a_logout_request() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.status()
    assert driver.end_session() is True
    token, logout = fake.sent[-2:]
    assert (token.path, token.kind) == ("/html/ssmp/common/GetRandToken.asp", "read")
    assert (logout.method, logout.path, logout.kind) == (
        "POST",
        "/logout.cgi?RequestFile=html/logout.html",
        "logout",
    )
    assert dict(logout.fields) == {"x.X_HW_Token": "session-token"}
    assert fake.logouts == 1 and driver.session_active() is False
    assert driver.end_session() is False  # nothing left to close


def test_nothing_is_closed_that_was_never_opened() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    assert driver.end_session() is False and not fake.sent
    bad = HuaweiFake()
    wrong = driver_for(bad, password="wrong")
    with pytest.raises(NotLoggedInError):
        wrong.login("root", "wrong")
    assert wrong.end_session() is False and bad.logouts == 0
    assert not [r for r in bad.sent if r.kind == "logout"]


def test_a_failed_logout_is_best_effort_and_still_forgets_the_cookie() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.status()
    fake.expire()  # the gateway already forgot us: its logout answers 403
    assert driver.end_session() is False
    assert driver.session_active() is False


def test_a_bad_password_is_tried_exactly_once() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake, password="wrong")
    with pytest.raises(NotLoggedInError) as exc:
        driver.status()
    assert fake.logins == 1  # no retry, ever: three bad attempts lock the gateway
    assert exc.value.exit_code == 8 and "1 of 3" in exc.value.why
    for text in (exc.value.what, exc.value.why, exc.value.how):
        assert "wrong" not in text and "d3Jvbmc=" not in text  # the password is never echoed


def test_two_local_logins_cannot_both_pass_the_same_lockout_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path))
    fake = HuaweiFake(bad_attempts=1)
    first = driver_for(fake)
    second = driver_for(fake)
    send = fake.send
    interleaved = False

    def interleave_at_the_login_token(request: HttpRequest) -> str:
        nonlocal interleaved
        if request.path == "/asp/GetRandCount.asp" and not interleaved:
            interleaved = True
            with pytest.raises(NotLoggedInError, match="another local command"):
                second.login("root", "incorrect")
        return send(request)

    monkeypatch.setattr(fake, "send", interleave_at_the_login_token)
    with pytest.raises(NotLoggedInError, match="rejected the login"):
        first.login("root", "incorrect")
    assert interleaved and fake.logins == 1 and fake.bad_attempts == 2


def test_a_rejection_the_gateway_did_not_count_says_it_may_not_be_a_wrong_password() -> None:
    """A wrong password moves the page's bad-attempt counter. A login that set no cookie and
    moved nothing is a firmware answering differently from the documented flow."""
    fake = HuaweiFake(answers_differently=True)
    with pytest.raises(NotLoggedInError) as exc:
        driver_for(fake).login("root", "secret")  # the right password
    assert "0 of 3 bad attempts" in exc.value.why
    assert "the count did not move, so this may not be a wrong password" in exc.value.why
    assert (
        "answers a login differently" in exc.value.how and "router detect --json" in exc.value.how
    )
    assert fake.logins == 1  # still tried once
    counted = HuaweiFake()
    with pytest.raises(NotLoggedInError) as wrong:
        driver_for(counted, password="wrong").login("root", "wrong")
    assert "did not move" not in wrong.value.why and "differently" not in wrong.value.how


def test_the_preflight_reads_the_login_page_and_sends_nothing_else() -> None:
    fake = HuaweiFake(bad_attempts=1)
    note = driver_for(fake).preflight()
    assert note == (
        "Huawei HG8145X6-X0: the gateway locks its login after 3 bad attempts (1 so far); "
        "router-cli sends your password once and never retries"
    )
    assert fake.gets == ["/"] and not fake.sent and fake.logins == 0


@pytest.mark.parametrize(
    ("fake", "error", "words"),
    [
        (HuaweiFake(bad_attempts=3, lock_left_s=60), NotLoggedInError, "locked"),
        (HuaweiFake(bad_attempts=2), NotLoggedInError, "nearly locked"),
        (HuaweiFake(encrypted=True), UnsupportedError, "encrypted login"),
    ],
    ids=["locked", "last-spare-attempt", "login-flow-not-spoken"],
)
def test_the_preflight_refuses_what_login_would_refuse(
    fake: HuaweiFake, error: type[Exception], words: str
) -> None:
    with pytest.raises(error) as exc:
        driver_for(fake).preflight()
    assert words in str(exc.value)
    assert not fake.sent  # not even a token request


def test_the_last_spare_attempt_is_not_spent() -> None:
    """Two bad attempts are on record: one more failure locks the web UI for the owner too."""
    fake = HuaweiFake(bad_attempts=2)
    with pytest.raises(NotLoggedInError) as exc:
        driver_for(fake).login("root", "secret")  # even the right password
    assert "nearly locked" in exc.value.what and "browser" in exc.value.how
    assert not fake.sent and fake.logins == 0  # nothing was sent: not even a token request


def test_a_locked_login_is_not_even_tried() -> None:
    fake = HuaweiFake(bad_attempts=3, lock_left_s=60)
    with pytest.raises(NotLoggedInError) as exc:
        driver_for(fake).login("root", "secret")
    assert "locked" in exc.value.what and "60 s" in exc.value.why
    assert not fake.sent


def test_a_login_flow_it_does_not_speak_is_refused_before_anything_is_sent() -> None:
    fake = HuaweiFake(encrypted=True)
    with pytest.raises(UnsupportedError) as exc:
        driver_for(fake).login("root", "secret")
    assert exc.value.exit_code == 6 and "encrypted login" in exc.value.what
    assert not fake.sent


def test_login_against_something_that_is_not_a_huawei_gateway() -> None:
    fake = HuaweiFake()
    fake.login_html = lambda: "<html>Residential Gateway Login</html>"  # type: ignore[method-assign]
    with pytest.raises(RouterError) as exc:
        driver_for(fake).login("root", "secret")
    assert "not a Huawei ONT login page" in exc.value.what and not fake.sent


def test_no_credentials_means_run_router_login() -> None:
    with pytest.raises(NotLoggedInError) as exc:
        HuaweiHG8xxx(HuaweiFake(), None).status()
    assert "router login --driver huawei_hg8xxx --host 192.168.0.1" in exc.value.how


def test_the_login_is_redacted_wherever_a_request_is_shown() -> None:
    fake = HuaweiFake()
    driver_for(fake).login("root", "secret")
    login = fake.sent[1]
    shown = json.dumps(login.to_dict(BASE))
    rendered = render_requests([login], BASE, show_secrets=False)
    for text in (shown, rendered):
        assert PASSWORD_B64 not in text and "secret" not in text and "token1" not in text
        assert "<redacted>" in text
    assert "Referer" not in shown  # headers are never part of the shown request
    assert PASSWORD_B64 in render_requests([login], BASE, show_secrets=True)


def test_a_session_that_ended_is_replaced_once() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.status()
    assert fake.logins == 1
    fake.expire()  # HTTP 403 on the next page: one fresh login, then the read goes through
    assert len(driver.devices()) == 4 and fake.logins == 2
    # ... and a gateway that keeps answering with its login form is given up on, not looped on
    fake.overrides["/html/bbsp/common/GetLanUserDevInfo.asp"] = fake.login_html()
    with pytest.raises(NotLoggedInError) as exc:
        driver.devices()
    assert "keeps showing its login page" in exc.value.what and fake.logins == 3


def test_a_page_the_account_may_not_read_is_a_page_error_not_a_login_loop() -> None:
    """ISP firmware shows its plain user account fewer pages than the admin account."""
    fake = HuaweiFake()
    forbidden = RouterError(what=f"GET {BASE}/x answered HTTP 403", why="Forbidden", how="")
    fake.overrides["/html/bbsp/common/getwanlist.asp"] = forbidden
    fake.overrides["/html/amp/opticinfo/opticinfo.asp"] = forbidden
    status = driver_for(fake).status()
    wan, optical = status.extra["unavailable"]
    assert wan.startswith("wan: the Huawei gateway refuses this account the page")
    assert optical.startswith("optical: the Huawei gateway refuses this account the page")
    assert status.router.model == "HG8145X6-X0"
    assert fake.logins == 1
    fake.overrides["/html/bbsp/common/GetLanUserDevInfo.asp"] = forbidden
    with pytest.raises(RouterError) as exc:
        driver_for(fake).devices()
    assert "--user <admin user>" in exc.value.how and exc.value.exit_code == 10


def test_every_request_carries_the_referer_the_documented_flow_sends() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.status()
    driver.devices()
    driver.end_session()
    assert fake.sent
    for request in fake.sent:
        assert ("Referer", BASE + "/") in request.headers, request.path


# ── the reads ────────────────────────────────────────────────────────────────
def test_info_and_status() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    info = driver.info()
    assert (info.driver, info.host, info.vendor) == ("huawei_hg8xxx", "192.168.0.1", "Huawei")
    assert (info.model, info.firmware, info.hardware) == (
        "HG8145X6-X0",
        "V5R020C10SSYN",
        "SYNTH.A",
    )
    status = driver.status()
    assert (status.uptime_s, status.uptime_text) == (93784, "1 days 02h:03m:04s")
    assert status.lan_ip == "192.168.0.1"
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.netmask, status.wan.gateway) == (
        "192.0.2.10",
        "255.255.255.0",
        "192.0.2.1",
    )
    assert status.wan.dns == ["192.0.2.53", "192.0.2.54"]
    assert status.extra["optical"] == {
        "link": "ok",
        "rx_dbm": -21.48,
        "tx_dbm": 2.31,
        "temperature_c": 47.0,
    }
    assert "unavailable" not in status.extra
    assert fake.logins == 1  # one login served every read of the run


def test_a_section_that_differs_is_reported_not_fatal() -> None:
    fake = HuaweiFake()
    fake.overrides["/html/bbsp/common/getWanDynamicData.asp"] = "<html>moved</html>"
    status = driver_for(fake).status()
    assert status.wan is None and status.router.model == "HG8145X6-X0"
    (problem,) = status.extra["unavailable"]
    assert problem.startswith("wan: the Huawei WAN pages have an unexpected layout")


def test_a_network_failure_in_a_section_is_not_swallowed() -> None:
    fake = HuaweiFake()
    fake.overrides["/html/amp/opticinfo/opticinfo.asp"] = NetworkError(
        what="could not reach", why="timed out", how=""
    )
    with pytest.raises(NetworkError):
        driver_for(fake).status()


def test_the_device_page_itself_must_be_the_documented_one() -> None:
    fake = HuaweiFake()
    fake.overrides["/html/ssmp/deviceinfo/deviceinfo.asp"] = "<html>nothing</html>"
    with pytest.raises(RouterError) as exc:
        driver_for(fake).status()
    assert exc.value.exit_code == 10 and "device information" in exc.value.what


def test_devices_are_the_online_clients_with_their_link() -> None:
    devices = {d.mac: d for d in driver_for(HuaweiFake()).devices()}
    assert sorted(devices) == [
        "02:00:00:00:00:10",
        "02:00:00:00:00:11",
        "02:00:00:00:00:12",
        "02:00:00:00:00:13",
    ]  # the offline one is not a connected device; the repeated row is one device
    pc, phone, tv, printer = (devices[f"02:00:00:00:00:1{n}"] for n in range(4))
    assert (pc.interface, pc.band, pc.rssi_dbm, pc.hostname) == ("lan", None, None, "synthetic-pc")
    assert (phone.interface, phone.band, phone.rssi_dbm) == ("wifi", "2.4GHz", -58)
    assert (tv.interface, tv.band, tv.rssi_dbm) == ("wifi", "5GHz", -47)
    assert (printer.hostname, printer.static_ip, pc.static_ip) == (None, True, False)


def test_devices_without_the_wifi_table_still_list() -> None:
    fake = HuaweiFake()
    fake.overrides["/html/amp/wlaninfo/getassociateddeviceinfo.asp"] = RouterError(
        what="POST /x answered HTTP 500", why="", how=""
    )
    devices = driver_for(fake).devices()
    assert len(devices) == 4 and all(d.rssi_dbm is None for d in devices)


def test_leases_mark_reservations_and_static_addresses() -> None:
    leases = {lease.mac: lease for lease in driver_for(HuaweiFake()).leases()}
    assert sorted(leases) == [f"02:00:00:00:00:{n}" for n in ("10", "11", "12", "13", "14", "20")]
    assert leases["02:00:00:00:00:10"].kind == "dynamic" and leases["02:00:00:00:00:10"].active
    assert leases["02:00:00:00:00:13"].kind == "static"
    assert not leases["02:00:00:00:00:14"].active  # offline, still remembered
    away = leases["02:00:00:00:00:20"]  # reserved, never seen
    assert (away.kind, away.ip, away.active) == ("reservation", "192.168.0.250", False)
    phone = leases["02:00:00:00:00:11"]  # reserved AND connected: keeps its name and state
    assert (phone.kind, phone.hostname, phone.active) == ("reservation", "synthetic-phone", True)


def test_areas() -> None:
    driver = driver_for(HuaweiFake())
    wan = driver.read_area("wan")
    assert wan["ipv4"] == "192.0.2.10" and wan["status"] == "Connected"
    assert [c["internet"] for c in wan["connections"]] == [True, False]
    assert driver.read_area("lan") == {"ip": "192.168.0.1", "netmask": "255.255.255.0"}
    assert driver.read_area("dhcp") == {
        "enabled": True,
        "pool_start": "192.168.0.2",
        "pool_end": "192.168.0.254",
        "lease_time": 86400,
        "dns": ["192.168.0.39", "192.168.0.1"],
        "domain": "lan",
    }
    two = driver.read_area("wifi-2g")
    assert (two["enabled"], two["ssid"], two["channel"], two["mode"]) == (
        True,
        "Synthetic-Net",
        6,
        "b/g/n",
    )
    assert two["auto_channel"] is True
    assert [(n["index"], n["ssid"], n["enabled"]) for n in two["networks"]] == [
        (1, "Synthetic-Net", True),
        (2, "Synthetic-Guest", False),
    ]
    five = driver.read_area("wifi-5g")
    assert (five["ssid"], five["channel"], five["auto_channel"]) == ("Synthetic-Net-5G", 36, False)
    assert driver.read_area("optical")["rx_dbm"] == -21.48
    for area in ("wan", "lan", "dhcp", "wifi-2g", "wifi-5g", "optical"):
        specs = driver.area_keys(area)
        assert specs and not any(s.writable for s in specs), area
        assert set(driver.read_area(area)) >= {s.key for s in specs if s.key != "connections"}


def test_a_radio_that_is_off_is_still_on_its_own_band() -> None:
    """A radio that is switched off reports channel 0: the band comes from the network index."""
    fake = HuaweiFake()
    tree = "InternetGatewayDevice.LANDevice.1.WLANConfiguration"
    fake.overrides["/html/amp/wlaninfo/wlaninfo.asp"] = (
        "function stWlan(domain,ssid,enable,Channel,AutoChannelEnable,X_HW_Standard) {}"
        f'new stWlan("{tree}.1","Home","1","11","1","n");'
        f'new stWlan("{tree}.5","Home\\x2d5G","0","0","1","ac");'
    )
    driver = driver_for(fake)
    five = driver.read_area("wifi-5g")
    assert (five["enabled"], five["ssid"], five["channel"]) == (False, "Home-5G", None)
    assert [(n["index"], n["enabled"]) for n in five["networks"]] == [(5, False)]
    assert driver.read_area("wifi-2g")["channel"] == 11


def test_wifi_keys_are_never_read() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.read_area("wifi-2g")
    driver.read_area("wifi-5g", show_secrets=True)
    assert not [p for p in fake.gets if "security" in p.lower() or "wlanbasic" in p.lower()]


def test_writes_are_unsupported_and_there_is_nothing_to_send() -> None:
    driver = driver_for(HuaweiFake())
    for call in (
        lambda: driver.plan_reserve("02:00:00:00:00:01", "192.168.0.9", None),
        lambda: driver.plan_unreserve("02:00:00:00:00:01"),
        lambda: driver.plan_area("dhcp", {"lease_time": "60"}),
        lambda: driver.plan_reboot(),
        lambda: driver.plan_password("root", "a", "b"),
    ):
        with pytest.raises(UnsupportedError):
            call()


# ── the path guard and the secrets, over a whole session ────────────────────
def test_no_read_goes_near_a_dangerous_path() -> None:
    fake = HuaweiFake()
    driver = driver_for(fake)
    driver.status()
    driver.devices()
    driver.leases()
    for area in driver.areas:
        driver.read_area(area)
    driver.end_session()
    paths = [*fake.gets, *(r.path for r in fake.sent if r.method == "GET")]
    assert paths  # the fake runs check_path on each of them; assert the data pages again here
    for path in paths:
        check_path(path)
    # the logout page may only be named by a logout request, never read
    with pytest.raises(SafetyError):
        check_path(H.LOGOUT_PATH)
    with pytest.raises(SafetyError):
        HttpTransport("http://192.0.2.1").send(HttpRequest("GET", H.LOGOUT_PATH, kind="read"))
    logouts = [r for r in fake.sent if "logout" in r.path]
    assert [r.kind for r in logouts] == ["logout"]
    for path in (
        H.TOKEN_PATH,
        H.LOGIN_PATH,
        H.SESSION_TOKEN_PATH,
        H.DEVICE_INFO,
        H.LAN_USERS,
        H.DHCP_STATIC,
        H.LAN_CONFIG,
        H.WLAN_INFO,
        H.WLAN_CLIENTS,
        H.OPTICS,
        H.WAN_LIST,
        H.WAN_FIELDS,
    ):
        check_path(path)


# ── through the CLI ──────────────────────────────────────────────────────────
@pytest.fixture
def cli_gateway(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> HuaweiFake:
    fake = HuaweiFake()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))

    def open_driver(args: Any, *, observed: tuple[str, str] | None = None) -> HuaweiHG8xxx:
        if observed is not None:
            assert observed[0] == "huawei_hg8xxx"
        driver = HuaweiHG8xxx(fake, creds("root", "secret"))
        _common.track(driver, args)
        return driver

    monkeypatch.setattr(_common, "open_driver", open_driver)
    return fake


def test_status_json_and_the_session_is_closed_afterwards(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["status", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["router"]["model"] == "HG8145X6-X0" and data["uptime_s"] == 93784
    assert cli_gateway.logins == 1 and cli_gateway.logouts == 1  # the dispatcher closed it
    cli.main(["status", "--json", "--keep-session"])
    capsys.readouterr()
    assert cli_gateway.logins == 2 and cli_gateway.logouts == 1  # --keep-session leaves it


def test_read_commands_and_refused_writes(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    for argv in (["devices"], ["leases"], ["dhcp"], ["lan"], ["wan"], ["wifi"], ["settings"]):
        assert cli.main([*argv, "--json"]) == 0, argv
        json.loads(capsys.readouterr().out)
    assert cli.main(["wifi", "--json", "--band", "5g"]) == 0
    assert json.loads(capsys.readouterr().out)["ssid"] == "Synthetic-Net-5G"
    for argv in (
        ["reserve", "02:00:00:00:00:01", "192.168.0.9", "--dry-run"],
        ["dhcp", "set", "lease_time=60", "--dry-run"],
        ["reboot", "--dry-run"],
    ):
        assert cli.main(argv) == 6, argv  # unsupported by this router
    capsys.readouterr()
    assert not [r for r in cli_gateway.sent if r.kind == "write"]


FORWARD_ENTRY = "/html/bbsp/portmapping/portmapping.asp"
FORWARD_RULES = "/html/bbsp/portmapping/portmappingnew.asp"
DMZ_PAGE = "/html/bbsp/dmz/dmz.asp"
RULE = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.PortMapping.4"
WAN = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1"


def _forward_page(*, rule: str = "", port: str = "", empty_ppp: str = "null") -> str:
    return f"""<script>
    function stPortMap(domain, ProtMapEnabled, RemoteHost, RemoteHostRange,
                       OperateRule, InClient, Description, ExternalIP) {{}}
    function stPortMappingPortList(domain, Protocol, InternalPort, ExternalPort,
                                   ExternalSrcPort, flag) {{}}
    var isSupportHybrid = '0';
    var isMapFlag = '0';
    var WanIPPortMapping = new Array({rule}null);
    var WanPPPPortMapping = new Array({empty_ppp});
    var WanIPPortMappingPortList = new Array({port}null);
    var WanPPPPortMappingPortList = new Array(null);
    var blank = new stPortMap("", "", "", "", "", "", "", "");
    </script>"""


def _dmz_page(rule: str = "") -> str:
    return f"""<script>
    function stDMZInfo(domain, DMZEnable, DMZHostIPAddress, flag) {{}}
    var isSupportHybrid = '0';
    var isMapFlag = '0';
    var IpDmzInfo = new Array({rule}null);
    var PppDmzInfo = new Array(null);
    </script>"""


def _enhanced_forward_entry() -> str:
    return """<script>
    var PORTMAPPING_ENHANCED = '1';
    var tedataGuide = '0';
    window.location.replace("portmappingnew.asp");
    </script>"""


def test_read_dhcp_from_main_pool_not_a_conditional_pool(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    cli_gateway.overrides[H.LAN_CONFIG] = """<script>
        function dhcpcnst(domain, dhcpStart, dhcpEnd, LeaseTime, Enable) {}
        function dhcpmainst(domain, enable, startip, endip, leasetime, l2relayenable,
                            HGWstartip, HGWendip, STBstartip, STBendip, Camerastartip,
                            Cameraendip, Computerstartip, Computerendip, Phonestartip,
                            Phoneendip, MainDNS, X_HW_Option125Enable, DNSServers, OptionEnable) {}
        var conditional = new Array(new dhcpcnst("example.ConditionalServingPool.7",
            "192.0.2.80", "192.0.2.99", "900", "1"), null);
        var main = new Array(new dhcpmainst(
            "InternetGatewayDevice.LANDevice.1.LANHostConfigManagement",
            "0", "192.0.2.20", "192.0.2.59", "7200", "0", "", "", "", "", "", "",
            "", "", "", "", "", "0", "192.0.2.53,192.0.2.54", "0"), null);
    </script>"""
    assert cli.main(["settings", "show", "dhcp", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "enabled": False,
        "pool_start": "192.0.2.20",
        "pool_end": "192.0.2.59",
        "lease_time": 7200,
        "dns": ["192.0.2.53", "192.0.2.54"],
        "domain": None,
    }
    content = cli_gateway.overrides[H.LAN_CONFIG]
    assert isinstance(content, str)
    cli_gateway.overrides[H.LAN_CONFIG] = content.replace(
        '"0", "192.0.2.20", "192.0.2.59", "7200", "0", "", "", "", "", "", "",\n'
        '            "", "", "", "", "", "0", "192.0.2.53,192.0.2.54", "0"',
        '"1"',
    )
    assert cli.main(["settings", "show", "dhcp", "--json"]) == 10
    assert "DHCP main pool" in capsys.readouterr().err


def test_list_rules_uses_firmware_arrays_and_associates_port_rows(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    forwarding = '"1", "198.51.100.24", "198.51.100.31", "", "192.0.2.42", "Documentation", ""'
    cli_gateway.overrides.update(
        {
            FORWARD_ENTRY: _enhanced_forward_entry(),
            FORWARD_RULES: _forward_page(
                rule=f'new stPortMap("{RULE}", {forwarding}), ',
                port=(
                    f'new stPortMappingPortList("{RULE}.X_HW_Portlist.2", '
                    '"TCP", "443", "8443:8445", "50000:50100", "0"), '
                ),
            ),
            DMZ_PAGE: _dmz_page(f'new stDMZInfo("{WAN}.X_HW_DMZ", "0", "192.0.2.44", "0"), '),
        }
    )
    assert cli.main(["port-forward", "list", "--json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 1
    assert (
        rules[0]["index"],
        rules[0]["local_ip"],
        rules[0]["protocol"],
        rules[0]["local_start"],
        rules[0]["external_start"],
        rules[0]["external_end"],
    ) == (0, "192.0.2.42", "tcp", 443, 8443, 8445)
    assert rules[0]["source_ip"] == "198.51.100.24"
    assert rules[0]["source_ip_end"] == "198.51.100.31"
    assert (rules[0]["source_port_start"], rules[0]["source_port_end"]) == (50000, 50100)
    assert cli.main(["port-forward", "list"]) == 0
    rendered = capsys.readouterr().out
    assert "198.51.100.24-198.51.100.31:50000-50100" in rendered
    assert cli.main(["dmz", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "entries": [
            {"index": 0, "host": "192.0.2.44", "enabled": False},
        ]
    }
    assert cli_gateway.logins == cli_gateway.logouts == 3
    assert not any(request.kind == "write" for request in cli_gateway.sent)


def test_empty_rule_arrays_are_valid_but_partially_unreadable_arrays_are_not(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    cli_gateway.overrides.update(
        {
            FORWARD_ENTRY: _enhanced_forward_entry(),
            FORWARD_RULES: _forward_page(),
            DMZ_PAGE: _dmz_page(),
        }
    )
    assert cli.main(["port-forward", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["dmz", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"entries": []}
    cli_gateway.overrides[FORWARD_RULES] = _forward_page(empty_ppp="unknownRows()")
    assert cli.main(["port-forward", "list", "--json"]) == 10
    assert "cannot read" in capsys.readouterr().err
    cli_gateway.overrides[DMZ_PAGE] = _dmz_page().replace(
        "var IpDmzInfo = new Array(null);", "var IpDmzInfo = new Array(null).concat(loadRows());"
    )
    assert cli.main(["dmz", "--json"]) == 10
    assert "cannot read" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["10.20.30.1", "router.example"])
def test_doctor_checks_lan_telnet_with_only_one_tcp_connect(
    cli_gateway: HuaweiFake,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    host: str,
) -> None:
    from router_cli import scan
    from router_cli.commands import doctor

    connects: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], *, timeout: float) -> Any:
        assert 0 < timeout <= 1
        connects.append(address)
        return nullcontext(object())

    monkeypatch.setattr(scan.socket, "create_connection", connect)
    monkeypatch.setattr(drivers, "detect", lambda _: ("huawei_hg8xxx", "Example ONT"))
    monkeypatch.setattr(doctor, "gateway_state", lambda _: None)
    assert cli.main(["doctor", "--host", host, "--json"]) == 0
    checks = json.loads(capsys.readouterr().out)["checks"]
    telnet = [c for c in checks if c["check"] == "LAN Telnet"]
    if host == "router.example":
        assert telnet == [] and connects == []
    else:
        assert connects == [(host, 23)]
        assert telnet[0]["ok"] is None and "answers" in telnet[0]["detail"]
        assert "provider" in telnet[0]["fix"]


def test_inventory_update_polls_a_huawei_gateway(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["inventory", "update", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["seen"] == 4 and summary["reservations"] == 2
    assert summary["router"] == {
        "driver": "huawei_hg8xxx",
        "model": "HG8145X6-X0",
        "host": "192.168.0.1",
    }
    assert cli_gateway.logins == 1 and cli_gateway.logouts == 1  # one login served the poll


def test_inventory_keeps_known_reservations_when_only_part_of_the_page_readable(
    cli_gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    def reservations() -> set[str]:
        assert cli.main(["inventory", "list", "--filter", "all", "--json"]) == 0
        return {
            device["reserved_ip"]
            for device in json.loads(capsys.readouterr().out)["devices"]
            if device["reserved_ip"]
        }

    assert cli.main(["inventory", "update", "--json"]) == 0
    capsys.readouterr()
    before = reservations()
    assert len(before) == 2
    cli_gateway.overrides["/html/bbsp/dhcpstatic/dhcpstatic.asp"] = fixture(
        "dhcpstatic.asp"
    ).replace('DHCPStaticAddress.2","1"', 'DHCPStaticAddress.2",1')
    assert cli.main(["inventory", "update", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["reservations"] is None
    assert reservations() == before


def test_a_disabled_reservation_is_not_reported_as_active() -> None:
    fake = HuaweiFake()
    static = "/html/bbsp/dhcpstatic/dhcpstatic.asp"
    fake.overrides[static] = fixture("dhcpstatic.asp").replace(
        'DHCPStaticAddress.2","1"', 'DHCPStaticAddress.2","0"'
    )
    driver = driver_for(fake)
    assert [reservation.ip for reservation in driver.reservations()] == ["192.168.0.250"]
    leases = {lease.mac: lease for lease in driver.leases()}
    assert leases["02:00:00:00:00:20"].kind == "reservation"
    assert leases["02:00:00:00:00:11"].kind != "reservation"


def test_router_login_stores_the_credentials_per_host_and_closes_its_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io

    from router_cli.commands import login

    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    credentials.store("192.168.0.1", "ubee_evw32c", "admin", "old-ubee-password")  # the old box
    fake = HuaweiFake()
    monkeypatch.setattr(login, "HttpTransport", lambda base, timeout: fake)
    monkeypatch.setattr(_common, "HttpTransport", lambda base, timeout: fake)
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    argv = ["login", "--host", "192.168.0.1", "--driver", "huawei", "--password-stdin", "--json"]
    assert cli.main(argv) == 8  # not logged in
    capsys.readouterr()
    assert fake.logins == 1 and fake.logouts == 0
    saved = credentials.entry("192.168.0.1")
    assert saved is not None and saved.driver == "ubee_evw32c"  # a failed login replaces nothing
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main(argv) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["driver"], data["user"], data["verified"]) == ("huawei_hg8xxx", "root", True)
    saved = credentials.entry("192.168.0.1")
    assert saved is not None and (saved.driver, saved.username) == ("huawei_hg8xxx", "root")
    assert saved.password == "secret"
    assert fake.logins == 2 and fake.logouts == 1  # the login that checked it was closed again


def test_detect_names_the_vendor(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from router_cli.commands import detect

    monkeypatch.setattr(detect, "HttpTransport", lambda base, timeout: HuaweiFake())
    assert cli.main(["detect", "--host", "192.168.0.1", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["driver"], data["model"], data["vendor"]) == (
        "huawei_hg8xxx",
        "HG8145X6-X0",
        "Huawei",
    )
    assert cli.main(["detect", "--host", "192.168.0.1"]) == 0
    assert capsys.readouterr().out.startswith(
        "http://192.168.0.1: Huawei HG8145X6-X0 -> driver huawei_hg8xxx"
    )


def test_the_default_user_is_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    args = argparse.Namespace(user=None)
    assert _common.resolve_user(args, "http://192.168.0.1", "huawei_hg8xxx") == "root"
