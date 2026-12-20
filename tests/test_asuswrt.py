"""ASUSWRT / Asuswrt-Merlin: the login page, detection, both login flows, the lockout rules, the
reads and the static-DHCP write plans — against a synthetic router (``asus_fakes``). Nothing here
touches a network, and the shapes are those of the vendor's web UI, not of a captured device."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from typing import Any

import pytest
from asus_fakes import ASUS as A_FIXTURES
from asus_fakes import SESSION_VALUE, AsusFake, login_page, token_cookie
from helpers import UbeeFake, UbusFake, creds
from huawei_fakes import HuaweiFake

from router_cli import drivers
from router_cli._errors import NetworkError, NotLoggedInError, RouterError, UsageError
from router_cli.commands import _common
from router_cli.drivers import asuswrt as A
from router_cli.drivers.asuswrt import AsusWRT
from router_cli.drivers.asuswrt_dhcp import parse_static_list
from router_cli.drivers.asuswrt_login import parse_login_page
from router_cli.drivers.asuswrt_values import decode
from router_cli.drivers.base import Capability, execute
from router_cli.http import HttpRequest, render_requests


def driver_for(fake: AsusFake, user: str = "admin", password: str = "secret") -> AsusWRT:
    return AsusWRT(fake, creds(user, password))


class _Page:
    """A host that serves one page for every path."""

    def __init__(self, text: str) -> None:
        self.base_url = "http://192.168.0.1"
        self.text = text
        self.gets: list[str] = []

    def get(self, path: str) -> str:
        self.gets.append(path)
        return self.text

    def send(self, request: HttpRequest) -> str:
        raise AssertionError("a probe sends nothing")


# ── the login page and detection ─────────────────────────────────────────────
def test_login_page_flows_and_model() -> None:
    v2 = parse_login_page(login_page("v2"))
    legacy = parse_login_page(login_page("legacy"))
    assert v2 is not None and legacy is not None
    assert (v2.flow, v2.model) == ("v2", "RT-AX00")
    assert (legacy.flow, legacy.model) == ("legacy", "RT-AC00")
    assert (v2.error_status, v2.error_num, v2.lock_time_s, v2.lock_warning) == (None, 0, 0, False)


def test_login_page_reads_the_lock_state() -> None:
    page = parse_login_page(
        login_page("v2", error_status="7", lock_time=42, error_num=5, last_time_lock_warning=1)
    )
    assert page is not None
    assert (page.error_status, page.lock_time_s, page.error_num, page.lock_warning) == (
        7,
        42,
        5,
        True,
    )


def test_probe_is_get_only_and_names_the_model() -> None:
    fake = AsusFake()
    assert AsusWRT.probe(fake) == "RT-AX00"
    assert fake.sent == [] and fake.gets == ["/Main_Login.asp"]


def test_probe_without_a_model_still_recognises_the_family() -> None:
    page = login_page("v2").replace('<div class="prod_madelName">RT-AX00</div>', "")
    page = page.replace("'RT-AX00' ==", "'' ==")
    assert AsusWRT.probe(_Page(page)) == "ASUSWRT router"


def test_probe_does_not_claim_other_vendors() -> None:
    huawei = HuaweiFake().login_html()
    luci = '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />'
    # the same words in prose are not the login form: the field names must both be there
    assert AsusWRT.probe(_Page(huawei)) is None
    assert AsusWRT.probe(_Page(luci)) is None
    assert AsusWRT.probe(_Page("<html>login_authorization only</html>")) is None
    assert AsusWRT.probe(UbeeFake()) is None
    assert AsusWRT.probe(UbusFake({})) is None


def test_probe_of_a_host_that_answers_404_is_none() -> None:
    class Missing:
        base_url = "http://192.168.0.1"

        def get(self, path: str) -> str:
            raise RouterError(what="HTTP 404", why="", how="")

    assert AsusWRT.probe(Missing()) is None  # type: ignore[arg-type]


def test_detect_registry_order() -> None:
    assert drivers.detect(AsusFake()) == ("asuswrt", "RT-AX00")
    assert drivers.detect(AsusFake(flow="legacy")) == ("asuswrt", "RT-AC00")
    assert drivers.detect(UbeeFake()) == ("ubee_evw32c", "EVW32C-0N")
    assert drivers.detect(HuaweiFake()) == ("huawei_hg8xxx", "HG8145X6-6Te")
    assert drivers.detect(UbusFake({})) == ("openwrt", "OpenWrt")
    assert drivers.get("asus") is AsusWRT and drivers.get("Merlin") is AsusWRT
    # a LuCI-looking page that carries the ASUS form is still ASUS: its probe is the specific one
    assert drivers.detect(_Page(login_page("v2") + "<!-- luci-static -->")) == (
        "asuswrt",
        "RT-AX00",
    )


def test_detect_of_an_unreachable_host_is_not_an_unknown_router() -> None:
    class Down:
        base_url = "http://192.168.0.1"

        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach", why="", how="")

    with pytest.raises(NetworkError):
        drivers.detect(Down())  # type: ignore[arg-type]


# ── the login ────────────────────────────────────────────────────────────────
def test_v2_login_sends_the_nonce_challenge_and_keeps_the_cookie() -> None:
    fake = AsusFake(flow="v2")
    driver = driver_for(fake)
    driver.login("admin", "secret")
    assert driver.session_active() and fake.logins == 1
    nonce_req, login_req, proof_read = fake.sent
    assert proof_read.path == "/appGet.cgi"  # the first read proves the token is accepted
    assert nonce_req.path == "/get_Nonce.cgi" and nonce_req.json_body is not None
    fields = dict(login_req.fields)
    expected = hashlib.sha256(f"admin:nonce1:secret:{fields['cnonce']}".encode()).hexdigest()
    assert fields["login_authorization"] == expected
    assert len(fields["cnonce"]) == 32 and len(fields["id"]) == 10
    assert nonce_req.json_body["id"] == fields["id"]
    # the proof is a hash, but is still masked in anything that prints the request
    shown = render_requests([login_req], fake.base_url, show_secrets=False)
    assert expected not in shown and fields["cnonce"] not in shown and "secret" not in shown
    assert all(agent.startswith("asusrouter-") for agent in fake.agents)
    assert dict(login_req.headers)["Referer"] == "http://192.168.0.1/Main_Login.asp"


def test_legacy_login_sends_base64_to_login_cgi() -> None:
    fake = AsusFake(flow="legacy")
    driver = driver_for(fake)
    driver.login("admin", "secret")
    request, proof_read = fake.sent
    assert proof_read.path == "/appGet.cgi"
    assert request.path == "/login.cgi" and request.kind == "login"
    assert dict(request.fields) == {"login_authorization": "YWRtaW46c2VjcmV0"}
    assert "YWRtaW46c2VjcmV0" not in render_requests([request], fake.base_url, False)
    assert driver.session_active()


def test_login_that_answers_only_a_cookie_is_a_session() -> None:
    fake = AsusFake(json_login=False)
    driver = driver_for(fake)
    driver.login("admin", "secret")
    assert driver.session_active()


def test_token_in_the_answer_body_becomes_the_session_cookie() -> None:
    """A transport whose jar the answer did not reach: the JSON asus_token is kept as a cookie."""
    fake = AsusFake()
    original = fake._login

    def login_without_cookie(right: bool) -> str:
        text = original(right)
        fake.cookies.clear()
        return text

    fake._login = login_without_cookie  # type: ignore[method-assign]
    driver = driver_for(fake)
    driver.login("admin", "secret")
    assert [c.value for c in fake.cookies] == [SESSION_VALUE]
    assert driver.info().vendor == "ASUS"


@pytest.mark.parametrize("flow", ["v2", "legacy"])
def test_wrong_password_is_tried_once_and_never_retried(flow: str) -> None:
    fake = AsusFake(flow=flow)
    driver = driver_for(fake, password="wrong")
    with pytest.raises(NotLoggedInError) as err:
        driver.devices()  # an unauthenticated read logs in with the stored credentials
    assert "error 3" in err.value.why
    assert fake.logins == 1
    assert not driver.session_active()
    assert fake.hooks == []


@pytest.mark.parametrize(
    ("status", "needle"),
    [(7, "try again"), (10, "CAPTCHA"), (11, "for good"), (9, "another client")],
)
def test_the_routers_login_answers_are_explained(status: int, needle: str) -> None:
    fake = AsusFake(bad_status=status)
    with pytest.raises(NotLoggedInError) as err:
        driver_for(fake).login("admin", "wrong")
    assert needle in (err.value.what + err.value.why + err.value.how)


@pytest.mark.parametrize(
    "state",
    [
        {"error_status": "7", "lock_time": 120, "error_num": 5},
        {"error_status": "11", "error_num": 10},
        {"error_status": "9"},
        {"error_num": 2},
        {"last_time_lock_warning": 1, "error_num": 9},
    ],
)
def test_a_login_the_router_would_count_against_a_lock_is_never_sent(
    state: dict[str, Any],
) -> None:
    fake = AsusFake(page_state=state)
    driver = driver_for(fake)
    with pytest.raises(NotLoggedInError):
        driver.preflight()
    with pytest.raises(NotLoggedInError):
        driver.login("admin", "secret")
    assert fake.sent == [] and fake.logins == 0


def test_preflight_is_get_only_and_says_which_flow() -> None:
    fake = AsusFake(flow="legacy")
    line = driver_for(fake).preflight()
    assert line is not None and "legacy login" in line and "RT-AC00" in line
    assert fake.sent == []


def test_a_login_the_router_ignores_reports_the_counter() -> None:
    fake = AsusFake(json_login=False)
    original = fake._login

    def silent_reject(right: bool) -> str:
        original(right)
        fake.cookies.clear()
        fake.session = None
        return "<html>nothing documented</html>"

    fake._login = silent_reject  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError) as err:
        driver_for(fake).login("admin", "secret")
    assert "no asus_token" in err.value.why
    assert fake.logins == 1


def test_html_answer_with_an_error_status_is_understood() -> None:
    fake = AsusFake()
    fake._login = lambda right: (
        "<script>top.location.href='/Main_Login.asp?error_status=3';</script>"
    )  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError) as err:
        driver_for(fake).login("admin", "secret")
    assert "error 3" in err.value.why


def test_no_credentials_is_a_diagnosed_error_not_a_login() -> None:
    fake = AsusFake()
    with pytest.raises(NotLoggedInError) as err:
        AsusWRT(fake).info()
    assert "router login --driver asuswrt" in err.value.how
    assert fake.sent == []


# ── the session ──────────────────────────────────────────────────────────────
def test_end_session_signs_out_only_a_session_this_driver_opened() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    assert driver.end_session() is False  # never logged in
    driver.info()
    assert driver.end_session() is True
    assert fake.logouts == 1 and not driver.session_active()
    assert driver.end_session() is False
    logout = fake.sent[-1]
    assert (logout.method, logout.path, logout.kind) == ("GET", "/Logout.asp", "logout")


def test_a_session_found_open_is_left_alone() -> None:
    fake = AsusFake()
    fake.session = SESSION_VALUE
    fake.cookies.set_cookie(token_cookie("192.168.0.1", SESSION_VALUE))
    driver = driver_for(fake)
    driver.info()
    assert fake.logins == 0 and driver.end_session() is False and fake.logouts == 0


def test_a_session_the_router_ended_is_replaced_once() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake.expire()
    assert driver.uptime_s() == 12345
    assert fake.logins == 2


def test_a_rejected_password_is_not_sent_again_in_the_same_run() -> None:
    """``inventory update`` swallows one failed read and goes on to the next: the second read
    must not submit the same bad password (each one moves the router toward a CAPTCHA)."""
    fake = AsusFake()
    driver = driver_for(fake, password="wrong")
    with pytest.raises(NotLoggedInError):
        driver.info()
    with pytest.raises(NotLoggedInError) as err:
        driver.devices()
    assert fake.logins == 1
    assert "not logging in" in err.value.what


def test_the_login_page_in_place_of_a_hook_answer_means_the_session_ended() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    original = fake._hook
    redirect = "<html><script>top.location.href='/Main_Login.asp'</script></html>"
    answers = iter([redirect])
    fake._hook = lambda hook: next(answers, None) or original(hook)  # type: ignore[method-assign]
    assert driver.info().model == "RT-AX00"  # one new login, then the read goes through
    assert fake.logins == 2


def test_a_session_that_keeps_ending_is_reported_not_looped() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    redirect = "<html><script>top.location.href='/Main_Login.asp'</script></html>"
    fake._hook = lambda hook: redirect  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError):
        driver.info()
    assert fake.logins <= 2


# ── reads ────────────────────────────────────────────────────────────────────
def test_info_reports_model_firmware_and_every_interface_mac() -> None:
    info = driver_for(AsusFake()).info()
    assert (info.driver, info.vendor, info.model) == ("asuswrt", "ASUS", "RT-AX00")
    assert info.firmware == "3.0.0.388_24198"
    assert info.serial == "SYNTHETIC0001"
    # LAN/bridge MAC first (what ARP shows), then label / WAN, then the radios; no duplicates
    assert info.macs == [
        "02:00:00:00:01:00",
        "02:00:00:00:01:01",
        "02:00:00:00:01:10",
        "02:00:00:00:01:11",
        "02:00:00:00:01:12",
    ]


def test_info_uses_one_request_and_the_retail_name_when_there_is_one() -> None:
    fake = AsusFake()
    fake.nvram["odmpid"] = "RT-AX00-RETAIL"
    info = driver_for(fake).info()
    assert (info.model, info.hardware) == ("RT-AX00-RETAIL", "RT-AX00")
    # one login-proof read (uptime), one for the identity
    appget = [r for r in fake.sent if r.path == "/appGet.cgi"]
    assert all(r.kind == "read" for r in appget)
    assert [h for h in fake.hooks if "nvram_get" in h] == [fake.hooks[-1]]
    assert "nvram_get(lan_hwaddr)" in fake.hooks[-1]


def test_status_has_uptime_wan_and_radios() -> None:
    status = driver_for(AsusFake()).status()
    assert status.uptime_s == 12345
    assert status.uptime_text and status.uptime_text.startswith("0 days 03h:25m:45s")
    assert status.lan_ip == "192.168.0.1"
    wan = status.wan
    assert wan is not None
    assert (wan.ipv4, wan.netmask, wan.gateway) == ("192.0.2.10", "255.255.255.0", "192.0.2.1")
    assert wan.dns == ["198.51.100.1", "198.51.100.2"]
    assert (wan.mac, wan.lease_time_s) == ("02:00:00:00:01:01", 86400)
    assert status.extra["wan_connected"] is True and status.extra["wan_proto"] == "dhcp"
    radios = status.extra["radios"]
    assert [(r["unit"], r["band"], r["channel"], r["enabled"]) for r in radios] == [
        (0, "2.4GHz", 6, True),
        (1, "5GHz", 36, True),
        (2, "5GHz-2", 100, False),
    ]
    assert radios[0]["mac"] == "02:00:00:00:01:10" and radios[0]["ssid"] == "synthetic-2g"


def test_status_without_an_uptime_answer_says_none_not_zero() -> None:
    fake = AsusFake()
    fake.uptime = ""
    status = driver_for(fake).status()
    assert status.uptime_s is None and status.uptime_text is None


def test_devices_normalise_the_client_list() -> None:
    devices = {d.mac: d for d in driver_for(AsusFake()).devices()}
    # the router's own AiBoard row is not a client
    assert "02:00:00:00:01:00" not in devices
    wired = devices["02:00:00:00:02:01"]
    assert (wired.ip, wired.hostname, wired.interface, wired.band, wired.rssi_dbm) == (
        "192.168.0.50",
        "printer",
        "lan",
        None,
        None,
    )
    phone = devices["02:00:00:00:02:03"]
    assert phone.hostname == "Alice phone"  # the nickname wins over the DHCP name
    assert (phone.interface, phone.band, phone.rssi_dbm, phone.connected_s) == (
        "wifi",
        "5GHz",
        -61,
        3723,
    )
    # the router also remembers clients that are gone (isOnline 0): not devices
    assert "02:00:00:00:02:04" not in devices and all(d.online for d in devices.values())
    assert devices["02:00:00:00:02:05"].static_ip is True
    assert devices["02:00:00:00:02:01"].static_ip is False


def test_client_list_of_an_unexpected_shape_is_a_diagnosed_error() -> None:
    fake = AsusFake()
    fake.clients = {"get_clientlist": "nope"}
    with pytest.raises(RouterError):
        driver_for(fake).devices()


def test_reservations_decode_the_firmwares_escaped_list() -> None:
    # the firmware prints "<" as &#60 and ">" as &#62, with no semicolon and a digit after it
    # ("&#6002:00:..."): a generic HTML unescape would read that as one big number
    reserved = driver_for(AsusFake()).reservations()
    assert [(r.mac, r.ip, r.name) for r in reserved] == [
        ("02:00:00:00:02:01", "192.168.0.50", "printer"),
        ("02:00:00:00:02:02", "192.168.0.51", "nas"),
    ]


def test_static_list_layouts() -> None:
    wide = parse_static_list("<02:00:00:00:00:01>192.168.0.9>198.51.100.1>cam")
    assert (wide[0].ip, wide[0].dns, wide[0].hostname, wide[0].columns) == (
        "192.168.0.9",
        "198.51.100.1",
        "cam",
        4,
    )
    old = parse_static_list(
        "<02:00:00:00:00:01>192.168.0.9<AA-BB-CC-00-00-02>192.168.0.10",
        hostnames="<02:00:00:00:00:01>cam",
    )
    assert [(e.mac, e.ip, e.hostname, e.columns) for e in old] == [
        ("02:00:00:00:00:01", "192.168.0.9", "cam", 2),
        ("aa:bb:cc:00:00:02", "192.168.0.10", "", 2),
    ]
    assert parse_static_list("") == []
    assert parse_static_list("<not-a-mac>192.168.0.9<02:00:00:00:00:01>") == []


def test_leases_are_the_reservations_plus_online_dhcp_clients() -> None:
    leases = {lease.mac: lease for lease in driver_for(AsusFake()).leases()}
    assert leases["02:00:00:00:02:01"].kind == "reservation"
    assert leases["02:00:00:00:02:02"].kind == "reservation"  # reserved, not in the client list
    assert leases["02:00:00:00:02:03"].kind == "dynamic"
    assert leases["02:00:00:00:02:03"].hostname == "Alice phone"
    assert "02:00:00:00:02:04" not in leases  # offline
    assert "02:00:00:00:02:05" not in leases  # static, not DHCP
    assert all(lease.expires is None for lease in leases.values())


def test_capabilities_are_what_the_driver_implements() -> None:
    driver = driver_for(AsusFake())
    for cap in (Capability.STATUS, Capability.DEVICES, Capability.LEASES, Capability.RESERVE):
        assert driver.supports(cap)
    for cap in (Capability.REBOOT, Capability.PORT_FORWARD, Capability.SETTINGS, Capability.RAW):
        assert not driver.supports(cap)
    assert "fixtures only" in " ".join(AsusWRT.notes)


# ── writes: static DHCP ──────────────────────────────────────────────────────
def test_reserve_rebuilds_the_list_from_the_live_value() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("AA-BB-CC-00-00-09", "192.168.0.60", "camera")
    assert plan.verified is False and plan.destructive is False
    assert fake.applied == []  # a plan sends nothing
    (request,) = plan.requests
    fields = dict(request.fields)
    assert (request.method, request.path, request.kind) == ("POST", "/start_apply.htm", "write")
    assert fields["dhcp_staticlist"] == (
        "<02:00:00:00:02:01>192.168.0.50>>printer"
        "<02:00:00:00:02:02>192.168.0.51>198.51.100.1>nas"
        "<AA:BB:CC:00:00:09>192.168.0.60>>camera"
    )
    assert (fields["action_mode"], fields["action_script"]) == ("apply_new", "restart_dnsmasq")
    assert (fields["dhcp_static_x"], fields["current_page"]) == ("1", "Advanced_DHCP_Content.asp")
    assert (fields["productid"], fields["lan_netmask"]) == ("RT-AX00", "255.255.255.0")
    assert dict(request.headers)["Referer"].endswith("/Advanced_DHCP_Content.asp")


def test_reserve_replaces_the_entry_of_the_same_mac_and_keeps_its_dns() -> None:
    fake = AsusFake()
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:02", "192.168.0.70", None)
    entry = dict(plan.requests[0].fields)["dhcp_staticlist"]
    assert entry.endswith("<02:00:00:00:02:02>192.168.0.70>198.51.100.1>nas")
    assert entry.count("02:00:00:00:02:02") == 1
    assert plan.summary.startswith("update")


def test_reserve_executes_and_the_router_reports_it_back() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", "camera")
    execute(plan, fake)
    assert [r.mac for r in driver.reservations()][-1] == "02:00:00:00:02:09"
    execute(driver.plan_unreserve("02:00:00:00:02:09"), fake)
    assert [r.mac for r in driver.reservations()] == ["02:00:00:00:02:01", "02:00:00:00:02:02"]


def test_run_plan_dry_run_prints_the_request(capsys: pytest.CaptureFixture[str]) -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    args = argparse.Namespace(dry_run=True, yes=False, json=False, show_secrets=False)
    assert _common.run_plan(driver, plan, args) == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "POST http://192.168.0.1/start_apply.htm" in out
    assert fake.applied == []


@pytest.mark.parametrize(
    ("mac", "ip", "name", "needle"),
    [
        ("02:00:00:00:02:09", "192.168.0.51", None, "already reserved"),
        ("02:00:00:00:02:09", "192.168.1.60", None, "not a host address"),
        ("02:00:00:00:02:09", "192.168.0.255", None, "not a host address"),
        ("02:00:00:00:02:09", "192.168.0.1", None, "router's own"),
        ("02:00:00:00:02:09", "192.168.0.60", "bad name!", "reservation name"),
        ("02:00:00:00:02:09", "not-an-ip", None, "not an IPv4"),
        ("nonsense", "192.168.0.60", None, "not a MAC"),
    ],
)
def test_reserve_refuses_what_the_router_would_reject(
    mac: str, ip: str, name: str | None, needle: str
) -> None:
    with pytest.raises(UsageError) as err:
        driver_for(AsusFake()).plan_reserve(mac, ip, name)
    assert needle in err.value.what


def test_unreserve_of_an_unknown_mac_is_a_usage_error() -> None:
    with pytest.raises(UsageError):
        driver_for(AsusFake()).plan_unreserve("02:00:00:00:02:77")


def test_a_list_in_the_older_layout_is_written_back_in_that_layout() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = "&#6002:00:00:00:02:01&#62192.168.0.50"
    fake.nvram["dhcp_hostnames"] = "&#6002:00:00:00:02:01&#62printer"
    driver = driver_for(fake)
    # an older page's row-reading script has no name column
    fake.dhcp_template = fake.dhcp_template.replace(
        "dhcp_staticlist_col[3]", "dhcp_staticlist_col[2]"
    )
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", "camera")
    assert dict(plan.requests[0].fields)["dhcp_staticlist"] == (
        "<02:00:00:00:02:01>192.168.0.50<02:00:00:00:02:09>192.168.0.60"
    )
    assert any("no name column" in note for note in plan.notes)


def test_reserve_says_when_it_turns_manual_assignment_on() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_static_x"] = "0"
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert any("turns it on" in note for note in plan.notes)


def test_an_empty_list_gets_the_current_wide_layout() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = ""
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", "cam")
    assert (
        dict(plan.requests[0].fields)["dhcp_staticlist"] == "<02:00:00:00:02:09>192.168.0.60>>cam"
    )


def test_constants_name_the_documented_endpoints() -> None:
    assert (A.LOGIN_PAGE, A.V2_LOGIN, A.LEGACY_LOGIN, A.NONCE_PATH) == (
        "/Main_Login.asp",
        "/login_v2.cgi",
        "/login.cgi",
        "/get_Nonce.cgi",
    )


# ── review findings ──────────────────────────────────────────────────────────
def test_an_explicit_captcha_status_stops_the_login_before_any_post() -> None:
    fake = AsusFake(page_state={"error_status": "10", "error_num": 0})
    driver = driver_for(fake)
    with pytest.raises(NotLoggedInError, match="CAPTCHA"):
        driver.preflight()
    with pytest.raises(NotLoggedInError):
        driver.login("admin", "secret")
    assert fake.sent == []


def test_a_token_the_router_does_not_accept_is_not_a_login() -> None:
    fake = AsusFake()
    fake._hook = lambda hook: '{"error_status": "2"}'  # type: ignore[method-assign]
    driver = driver_for(fake)
    with pytest.raises(NotLoggedInError, match="does not accept"):
        driver.login("admin", "secret")
    assert not driver.session_active()


@pytest.mark.parametrize(
    ("base", "https_only"),
    [
        ("http://192.168.0.1", False),
        ("https://192.168.0.1", True),
        ("http://router", False),
        ("http://[fd00::1]", False),
    ],
)
def test_a_json_only_token_is_sent_back_by_the_real_cookie_jar(base: str, https_only: bool) -> None:
    """The token seeded from the answer body must be a cookie the jar really sends to
    /appGet.cgi: right domain (a single-label host gets ``.local`` from urllib), right scheme."""
    fake = AsusFake()
    fake.base_url = base
    original = fake._login

    def login_without_cookie(right: bool) -> str:
        text = original(right)
        fake.cookies.clear()
        return text

    fake._login = login_without_cookie  # type: ignore[method-assign]
    driver_for(fake).login("admin", "secret")
    secure_request = urllib.request.Request(base.replace("http://", "https://") + "/appGet.cgi")
    fake.cookies.add_cookie_header(secure_request)
    assert secure_request.get_header("Cookie") == f"asus_token={SESSION_VALUE}"
    plain_request = urllib.request.Request(base.replace("https://", "http://") + "/appGet.cgi")
    fake.cookies.add_cookie_header(plain_request)
    assert (plain_request.get_header("Cookie") is None) is https_only


def test_a_partial_answer_never_becomes_a_rewrite_of_the_whole_list() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    original = fake._hook

    def without_list(hook: str) -> str:
        data = json.loads(original(hook))
        data.pop("dhcp_staticlist", None)
        return json.dumps(data)

    fake._hook = without_list  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="no DHCP reservation list"):
        driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    with pytest.raises(RouterError):
        driver.reservations()  # a read must not report "no reservations" either

    def null_list(hook: str) -> str:
        data = json.loads(original(hook))
        data["dhcp_staticlist"] = None
        return json.dumps(data)

    fake._hook = null_list  # type: ignore[method-assign]
    with pytest.raises(RouterError):
        driver.plan_unreserve("02:00:00:00:02:01")
    assert fake.applied == []


def test_a_row_that_does_not_parse_blocks_the_rewrite() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] += "&#60garbled-row&#62192.168.0.77"
    with pytest.raises(RouterError, match="not rewriting") as err:
        driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert "unreadable" in err.value.why


def test_a_genuinely_empty_list_is_still_writable() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = ""
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert dict(plan.requests[0].fields)["dhcp_staticlist"] == "<02:00:00:00:02:09>192.168.0.60>>"


def test_removing_a_rule_keeps_manual_assignment_off_when_it_was_off() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_static_x"] = "0"
    plan = driver_for(fake).plan_unreserve("02:00:00:00:02:01")
    fields = dict(plan.requests[0].fields)
    assert fields["dhcp_static_x"] == "0"
    assert fields["dhcp_staticlist"] == "<02:00:00:00:02:02>192.168.0.51>198.51.100.1>nas"
    on = AsusFake()
    assert (
        dict(driver_for(on).plan_unreserve("02:00:00:00:02:01").requests[0].fields)["dhcp_static_x"]
        == "1"
    )


def test_the_first_rule_uses_the_layout_the_dhcp_page_shows() -> None:
    """An empty list says nothing about its layout; the page's own script does. Without a
    name column in that script the short layout is written (every firmware reads it)."""
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = ""
    fake.dhcp_template = fake.dhcp_template.replace(
        "dhcp_staticlist_col[3]", "dhcp_staticlist_col[2]"
    )
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", "cam")
    assert dict(plan.requests[0].fields)["dhcp_staticlist"] == "<02:00:00:00:02:09>192.168.0.60"
    assert any("no name column" in note for note in plan.notes)
    assert AsusWRT.reservation_names is False  # so `router reserve` keeps the name locally


def test_an_apply_the_router_did_not_take_is_an_error_not_done() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    original = fake.send

    def expire_before_apply(request: HttpRequest) -> str:
        if request.path == "/start_apply.htm":
            fake.expire()  # the session ends between the last check and the apply
        return original(request)

    fake.send = expire_before_apply  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="did not apply"):
        execute(plan, fake)
    assert [r.mac for r in driver.reservations()] == ["02:00:00:00:02:01", "02:00:00:00:02:02"]


def test_a_list_changed_since_the_plan_is_not_overwritten() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    fake.nvram["dhcp_staticlist"] += "&#6002:00:00:00:02:0a&#62192.168.0.61&#62&#62other"
    with pytest.raises(RouterError, match="changed since this plan"):
        execute(plan, fake)
    assert fake.applied == []


def test_the_write_form_is_the_live_pages_form_not_a_hand_built_list() -> None:
    fake = AsusFake()
    fake.dhcp_template = fake.dhcp_template.replace(
        '<input type="text" name="dhcp_dns1_x" value="">',
        '<input type="text" name="dhcp_dns1_x" value="198.51.100.9">',
    )
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    fields = dict(plan.requests[0].fields)
    # settings the command did not touch travel as the page renders them
    assert (fields["dhcp_start"], fields["dhcp_end"], fields["dhcp_dns1_x"]) == (
        "192.168.0.100",
        "192.168.0.254",
        "198.51.100.9",
    )
    # a disabled control is not sent, as in a browser
    assert "vpnc_dev_policy_list" not in fields
    broken = AsusFake()
    broken.dhcp_template = broken.dhcp_template.replace('name="dhcp_staticlist"', 'name="other"')
    with pytest.raises(RouterError, match="no form this driver can fill"):
        driver_for(broken).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)


def test_an_untouched_row_keeps_its_own_layout() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] = "&#6002:00:00:00:02:01&#62192.168.0.50&#62198.51.100.1"
    fake.nvram["dhcp_hostnames"] = "&#6002:00:00:00:02:01&#62printer"
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", "cam")
    assert dict(plan.requests[0].fields)["dhcp_staticlist"] == (
        "<02:00:00:00:02:01>192.168.0.50>198.51.100.1<02:00:00:00:02:09>192.168.0.60>>cam"
    )


def test_an_all_zero_mac_is_refused() -> None:
    with pytest.raises(UsageError):
        driver_for(AsusFake()).plan_reserve("00:00:00:00:00:00", "192.168.0.60", None)


def test_a_reserved_client_still_on_another_address_keeps_its_live_lease() -> None:
    fake = AsusFake()
    fake.clients["get_clientlist"]["02:00:00:00:02:03"]["ip"] = "192.168.0.101"
    fake.nvram["dhcp_staticlist"] += "&#6002:00:00:00:02:03&#62192.168.0.80&#62&#62phone"
    leases = [lease for lease in driver_for(fake).leases() if lease.mac == "02:00:00:00:02:03"]
    assert sorted((lease.kind, lease.ip) for lease in leases) == [
        ("dynamic", "192.168.0.101"),
        ("reservation", "192.168.0.80"),
    ]


@pytest.mark.parametrize("seconds", ["0", "9999999999999"])
def test_an_uptime_that_is_not_a_reading_is_none(seconds: str) -> None:
    fake = AsusFake()
    fake.uptime = f"Mon, 01 Jan 2024 00:00:00 +0000({seconds} secs since boot)"
    assert driver_for(fake).uptime_s() is None


@pytest.mark.parametrize(
    "state",
    ['{"error_status":"","error_num":null}', '{"error_status":"x","error_num":0}'],
)
def test_malformed_lock_counters_are_not_zero_failures(state: str) -> None:
    text = re.sub(r"tryParseJSON\('.*?'\)", lambda _m: f"tryParseJSON('{state}')", login_page("v2"))
    fake = AsusFake()
    fake._serve = lambda path: text  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError, match="unreadable"):
        driver_for(fake).login("admin", "secret")
    assert fake.sent == []


def test_a_form_hidden_in_a_comment_or_an_attribute_does_not_pick_the_flow() -> None:
    live = login_page("legacy")
    commented = live.replace("<form", '<!-- <form action="login_v2.cgi"> --><form', 1)
    page = parse_login_page(commented)
    assert page is not None and page.flow == "legacy"
    data_attr = login_page("v2").replace("<form", '<form data-action="login.cgi"', 1)
    page = parse_login_page(data_attr)
    assert page is not None and page.flow == "v2"
    both = login_page("v2").replace(
        "</form>",
        '</form><form action="login.cgi"><input name="login_authorization">'
        '<input name="login_passwd"></form>',
    )
    assert parse_login_page(both) is None


def test_the_fixtures_stay_synthetic_after_the_firmwares_escapes_are_decoded() -> None:
    """``test_fixtures_are_synthetic`` cannot see ``&#6002:00:...`` or ``&#62192.168.0.50``."""
    text = (A_FIXTURES / "nvram.json").read_text(encoding="utf-8")
    decoded = text.replace("&#60", "<").replace("&#62", ">")
    for mac in re.findall(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", decoded):
        assert mac.lower().startswith("02:00:00"), mac
    for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", decoded):
        assert ip.startswith(("192.168.0.", "192.0.2.", "198.51.100.", "255.")), ip


def test_a_client_address_that_is_not_an_ip_is_not_kept() -> None:
    fake = AsusFake()
    fake.clients["get_clientlist"]["02:00:00:00:02:03"]["ip"] = "internal.example"
    fake.clients["get_clientlist"]["02:00:00:00:02:05"]["ip"] = "192.168.0.103"
    devices = {d.mac: d for d in driver_for(fake).devices()}
    assert devices["02:00:00:00:02:03"].ip is None
    assert devices["02:00:00:00:02:05"].ip == "192.168.0.103"
    assert "02:00:00:00:02:03" not in {lease.mac for lease in driver_for(fake).leases()}


def test_the_firmwares_byte_escapes_are_decoded_one_by_one() -> None:
    # ' is &#39 and the digit after it is a digit; UTF-8 bytes come one escape each
    assert decode("Joe&#392G") == "Joe'2G"
    assert decode("Caf&#195&#169") == "Café"
    assert decode("&#6002:00&#62192.168.0.1") == "<02:00>192.168.0.1"
    assert decode("a&#38&#60b") == "a&<b"
    # named entities are not the firmware's encoding: a literal "&amp" is sent as "&#38amp"
    assert decode("plain &amp; named") == "plain &amp; named"
    assert decode("Tom&#38ampJerry") == "Tom&ampJerry"


def test_a_comment_naming_the_other_flow_does_not_choose_it() -> None:
    text = login_page("legacy").replace(
        "<script>", "<script>\n// the new firmware posts to login_v2.cgi instead\n", 1
    )
    page = parse_login_page(text)
    assert page is not None and page.flow == "legacy"
    assert parse_login_page(login_page("v2").replace('action="login_v2.cgi"', "")) is None


def test_a_login_page_whose_lock_state_cannot_be_read_is_not_submitted_to() -> None:
    fake = AsusFake()
    fake._serve = lambda path: login_page("v2").replace("tryParseJSON('", "tryParseJSON('{")  # type: ignore[method-assign]
    driver = driver_for(fake)
    assert AsusWRT.probe(fake) == "RT-AX00"  # still recognised ...
    with pytest.raises(NotLoggedInError, match="unreadable"):
        driver.login("admin", "secret")  # ... but nothing is sent
    assert fake.sent == []


def test_a_lost_answer_to_the_password_post_is_not_followed_by_another_post() -> None:
    fake = AsusFake(flow="legacy")
    original = fake.send

    def timeout_on_login(request: HttpRequest) -> str:
        if request.path == "/login.cgi":
            fake.logins += 1
            raise NetworkError(what="could not reach", why="timed out", how="")
        return original(request)

    fake.send = timeout_on_login  # type: ignore[method-assign]
    driver = driver_for(fake)
    with pytest.raises(NetworkError):
        driver.info()  # the answer to the password POST is lost: the outcome is unknown
    with pytest.raises(NotLoggedInError, match="not logging in"):
        driver.devices()
    assert fake.logins == 1


def test_a_verification_answer_without_the_expected_field_is_not_a_login() -> None:
    fake = AsusFake()
    fake._hook = lambda hook: '{"error_status": "0"}'  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError, match="does not accept"):
        driver_for(fake).login("admin", "secret")
    assert fake.logouts == 1  # the router did open a session: it is signed out again


def test_a_malformed_token_is_refused_without_being_printed() -> None:
    fake = AsusFake()
    fake._login = lambda right: json.dumps({"asus_token": "bad token\r\nSet-Cookie: x"})  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError) as err:
        driver_for(fake).login("admin", "secret")
    assert "Set-Cookie" not in err.value.render()


def test_rows_the_rewrite_would_truncate_block_it() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_staticlist"] += "&#6002:00:00:00:02:08&#62192.168.0.58&#62&#62cam&#62extra"
    with pytest.raises(RouterError) as err:
        driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    assert "more than 4 columns" in err.value.why
    assert [r.mac for r in driver_for(fake).reservations()][-1] == "02:00:00:00:02:08"  # reads fine


@pytest.mark.parametrize("flag", ["", "2", "on"])
def test_an_unknown_enable_flag_blocks_the_rewrite(flag: str) -> None:
    fake = AsusFake()
    fake.nvram["dhcp_static_x"] = flag
    with pytest.raises(RouterError) as err:
        driver_for(fake).plan_unreserve("02:00:00:00:02:01")
    assert "dhcp_static_x" in err.value.why


def test_an_apply_the_router_acknowledges_but_does_not_store_is_an_error() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    original = fake.send

    def ack_without_storing(request: HttpRequest) -> str:
        if request.path == "/start_apply.htm":
            fake.applied.append(dict(request.fields))
            return "<html>ok</html>"
        return original(request)

    fake.send = ack_without_storing  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="did not apply") as err:
        execute(plan, fake)
    assert "reading the list back" in err.value.why


def test_disabled_reservations_are_inactive_and_do_not_hide_the_live_lease() -> None:
    fake = AsusFake()
    fake.nvram["dhcp_static_x"] = "0"
    fake.clients["get_clientlist"]["02:00:00:00:02:03"]["ip"] = "192.168.0.101"
    fake.nvram["dhcp_staticlist"] += "&#6002:00:00:00:02:03&#62192.168.0.80"
    leases = driver_for(fake).leases()
    reserved = [lease for lease in leases if lease.kind == "reservation"]
    assert reserved and not any(lease.active for lease in reserved)
    live = [
        lease for lease in leases if lease.mac == "02:00:00:00:02:03" and lease.kind == "dynamic"
    ]
    assert [lease.ip for lease in live] == ["192.168.0.101"]


def test_a_hostnames_field_in_the_apply_form_blocks_the_write() -> None:
    fake = AsusFake()
    fake.dhcp_template = fake.dhcp_template.replace(
        '<input type="text" name="dhcp_dns1_x"',
        '<input type="hidden" name="dhcp_hostnames" value="">\n'
        '<input type="text" name="dhcp_dns1_x"',
    )
    with pytest.raises(RouterError, match="not rewriting"):
        driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)


def test_a_setting_changed_since_the_plan_is_not_overwritten() -> None:
    fake = AsusFake()
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    fake.dhcp_template = fake.dhcp_template.replace(
        'name="dhcp_end" value="192.168.0.254"', 'name="dhcp_end" value="192.168.0.200"'
    )
    with pytest.raises(RouterError, match="settings changed since this plan"):
        execute(plan, fake)
    assert fake.applied == []


def test_password_controls_of_the_live_form_are_masked_in_the_plan() -> None:
    fake = AsusFake()
    fake.dhcp_template = fake.dhcp_template.replace(
        '<input type="text" name="dhcp_dns1_x"',
        '<input type="password" name="admin_pass" value="hunter2">\n'
        '<input type="text" name="dhcp_dns1_x"',
    )
    plan = driver_for(fake).plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    shown = render_requests(plan.requests, fake.base_url, show_secrets=False)
    assert "hunter2" not in shown and "admin_pass=<redacted>" in shown


def test_a_dns_override_lost_by_the_apply_is_caught_on_read_back() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    plan = driver.plan_reserve("02:00:00:00:02:09", "192.168.0.60", None)
    original = fake.send

    def drop_dns(request: HttpRequest) -> str:
        out = original(request)
        if request.path == "/start_apply.htm":
            fake.nvram["dhcp_staticlist"] = fake.nvram["dhcp_staticlist"].replace(
                "198.51.100.1", ""
            )
        return out

    fake.send = drop_dns  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="did not apply"):
        execute(plan, fake)


def test_a_session_that_keeps_ending_gets_one_new_login_per_run() -> None:
    fake = AsusFake()
    driver = driver_for(fake)
    driver.info()
    fake._hook = lambda hook: '{"error_status": "2"}'  # type: ignore[method-assign]
    for _ in range(3):
        with pytest.raises(NotLoggedInError):
            driver.uptime_s()
    assert fake.logins == 2
