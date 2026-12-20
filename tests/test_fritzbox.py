"""FRITZ!Box over TR-064 against a fake box (FRITZ!'s documents; no real box was available)."""

from __future__ import annotations

import io
import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
from fakelan import FakeLan
from fritz_fakes import FRITZ, FritzFake, fixture_text
from helpers import UbeeFake, UbusFake, creds
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials
from router_cli._errors import NetworkError, NotLoggedInError, RouterError, UnsupportedError
from router_cli.commands import _common
from router_cli.drivers import ALIASES, DRIVERS, detect, get
from router_cli.drivers.base import Capability
from router_cli.drivers.fritzbox import (
    FritzBox,
    SoapRequest,
    Tr064Fault,
    digest,
    parse_boxinfo,
    parse_description,
)
from router_cli.http import render_requests

LAN = "02:00:00:00:00:01"
BSSIDS = ["02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"]
# the response of the worked example in FRITZ!'s "TR-064 First Steps", chapter 10.7
FIRST_STEPS_RESPONSE = "b4f67585f22b0af7" + "c4615db5a18faa14"


def driver(**kw: Any) -> tuple[FritzBox, FritzFake]:
    fake = FritzFake(**kw)
    return FritzBox(fake, creds("tester", "secret")), fake


def with_fake(fake: FritzFake) -> FritzBox:
    return FritzBox(fake, creds("tester", "secret"))


def anonymous(fake: FritzFake) -> FritzBox:
    return FritzBox(fake)


# ── the documents and the arithmetic ─────────────────────────────────────────
def test_digest_is_the_worked_example_of_the_first_steps_document() -> None:
    assert (
        digest("admin", "F!Box SOAP-Auth", "gurkensalat", "F758BE72FB999CEA")
        == FIRST_STEPS_RESPONSE
    )


def test_boxinfo_serial_is_reported_as_the_lan_mac() -> None:
    box = parse_boxinfo(fixture_text("jason_boxinfo.xml"))
    assert box is not None
    assert (box.name, box.version, box.hardware, box.mac) == (
        "FRITZ!Box 7590",
        "154.07.57",
        "226",
        LAN,
    )


def test_description_lists_services_of_nested_devices() -> None:
    description = parse_description(fixture_text("tr64desc.xml"))
    assert description.model == "FRITZ!Box 7590"
    assert description.mac == LAN  # the root device's serialNumber, not the LANDevice's
    assert description.services["Hosts:1"] == "/upnp/control/hosts"
    assert description.services["WANIPConnection:1"] == "/upnp/control/wanipconnection1"
    assert description.services["WLANConfiguration:3"] == "/upnp/control/wlanconfig3"


# ── detection ────────────────────────────────────────────────────────────────
def test_detect_recognises_a_fritzbox_by_get_only_boxinfo() -> None:
    fake = FritzFake()
    assert detect(fake) == ("fritzbox", "FRITZ!Box 7590")
    assert "/jason_boxinfo.xml" in fake.gets and not any(g.startswith(":") for g in fake.gets)
    assert fake.sent == []  # the probe never sent a request: no login, no SOAP


@pytest.mark.parametrize(
    "other",
    [UbusFake({}), UbeeFake(logged_in=False), HuaweiFake()],
    ids=["openwrt", "ubee", "huawei"],
)
def test_other_vendors_are_not_claimed(other: Any) -> None:
    assert FritzBox.probe(other) is None


@pytest.mark.parametrize(
    "text",
    [
        "<html><body>index</body></html>",
        '<BoxInfo xmlns="http://example.com/other"><Name>x</Name></BoxInfo>',
        '<j:BoxInfo xmlns:j="http://jason.avm.de/updatecheck/"><j:HW>1</j:HW></j:BoxInfo>',
        "",
    ],
)
def test_a_page_that_is_not_boxinfo_is_not_a_fritzbox(text: str) -> None:
    assert parse_boxinfo(text) is None


def test_probe_lets_an_unreachable_host_propagate() -> None:
    class Down:
        base_url = "http://192.168.0.9"

        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach", why="timed out", how="")

    with pytest.raises(NetworkError):
        FritzBox.probe(Down())  # type: ignore[arg-type]


def test_registry_and_aliases() -> None:
    assert DRIVERS["fritzbox"] is FritzBox
    assert get("fritz!box") is FritzBox and ALIASES["avm"] == "fritzbox"


# ── identity ─────────────────────────────────────────────────────────────────
def test_info_without_a_login_is_the_public_identity() -> None:
    fake = FritzFake()
    info = anonymous(fake).info()
    assert (info.model, info.vendor, info.firmware, info.hardware) == (
        "FRITZ!Box 7590",
        "AVM",
        "154.07.57",
        "226",
    )
    assert info.serial == ""  # boxinfo's "Serial" is the MAC, and it is reported as one
    assert info.macs == [LAN]
    assert fake.sent == []


def test_info_with_a_login_adds_every_radio_bssid() -> None:
    d, fake = driver()
    assert d.info().macs == [LAN, *BSSIDS]
    assert fake.rejected_auths == 0


def test_info_keeps_the_public_identity_when_the_login_is_refused() -> None:
    fake = FritzFake()
    refused = FritzBox(fake, creds("tester", "wrong"))
    assert refused.info().macs == [LAN]
    assert fake.rejected_auths == 1


def test_info_without_the_radio_right_keeps_the_public_identity() -> None:
    d, fake = driver()
    fake.faults[("WLANConfiguration:1", "GetInfo")] = 606
    assert d.info().macs == [LAN]


def test_info_falls_back_to_the_description_without_boxinfo() -> None:
    info = anonymous(FritzFake(boxinfo=False)).info()
    assert (info.model, info.macs, info.firmware) == ("FRITZ!Box 7590", [LAN], "")


# ── authentication ───────────────────────────────────────────────────────────
def test_login_answers_the_challenge_once_and_chains_the_nonce() -> None:
    d, fake = driver()
    d.login("tester", "secret")
    d.uptime_s()
    d.uptime_s()
    assert fake.rejected_auths == 0
    # request 1 is an InitChallenge, 2 a ClientAuth; the next ones go on with the nonce the
    # previous answer announced (the fake rejects anything else)
    kinds = [
        ("<h:InitChallenge" in r.envelope, "<h:ClientAuth" in r.envelope)  # type: ignore[attr-defined]
        for r in fake.sent
    ]
    assert kinds == [(True, False), (False, True), (False, True), (False, True)]
    assert len(fake.client_auths) == 3


def test_a_wrong_password_is_one_rejected_attempt_and_then_nothing_is_sent() -> None:
    fake = FritzFake()
    d = anonymous(fake)
    with pytest.raises(NotLoggedInError) as first:
        d.login("tester", "wrong")
    assert fake.rejected_auths == 1
    sent = len(fake.sent)
    with pytest.raises(NotLoggedInError) as again:
        d.uptime_s()
    assert again.value is first.value and len(fake.sent) == sent  # no second attempt hits the box


def test_a_wrong_user_name_is_rejected_too() -> None:
    fake = FritzFake()
    with pytest.raises(NotLoggedInError):
        anonymous(fake).login("admin", "secret")
    assert fake.rejected_auths == 1


def test_a_stale_cached_nonce_is_retried_once_with_the_fresh_one() -> None:
    d, fake = driver()
    d.uptime_s()
    fake.forget_nonce()
    assert d.uptime_s() == 93784
    assert fake.rejected_auths == 1  # the stale one; the retry was accepted


def test_no_credentials_on_a_protected_box_says_how_to_log_in() -> None:
    fake = FritzFake()
    with pytest.raises(NotLoggedInError) as err:
        anonymous(fake).uptime_s()
    assert "router login --driver fritzbox" in err.value.how
    assert fake.client_auths == []


def test_a_box_without_a_password_needs_no_header() -> None:
    fake = FritzFake(protected=False)
    assert anonymous(fake).uptime_s() == 93784
    assert "<s:Header>" not in fake.sent[0].envelope  # type: ignore[attr-defined]


def test_the_digest_is_masked_in_rendered_requests() -> None:
    d, fake = driver()
    d.uptime_s()
    text = render_requests(fake.sent, fake.base_url, show_secrets=False)
    assert "<Auth><redacted></Auth>" in text
    last = fake.sent[-1]
    assert isinstance(last, SoapRequest)
    assert re.search(r"<Auth>[0-9a-f]{32}</Auth>", last.shown_body(show_secrets=True))


def test_an_http_error_is_a_diagnosed_router_error() -> None:
    d, fake = driver()
    fake.http_errors[("DeviceInfo:1", "GetInfo")] = "500"
    with pytest.raises(RouterError) as err:
        d.uptime_s()
    assert "DeviceInfo:1:GetInfo failed" in err.value.what
    assert "TR-064" in err.value.how


def test_a_documented_fault_carries_its_code() -> None:
    d, fake = driver()
    fake.faults[("DeviceInfo:1", "GetInfo")] = 401
    with pytest.raises(Tr064Fault) as err:
        d.uptime_s()
    assert err.value.code == 401


# ── transport plumbing ───────────────────────────────────────────────────────
class _Recorder:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.paths: list[str] = []

    def get(self, path: str) -> str:
        self.paths.append(path)
        return fixture_text("tr64desc.xml")

    def send(self, request: Any) -> str:  # pragma: no cover - preflight only reads
        raise AssertionError


@pytest.mark.parametrize(
    ("base", "path"),
    [
        ("http://192.168.0.1", ":49000/tr64desc.xml"),
        ("https://192.168.0.1", ":49443/tr64desc.xml"),
        ("http://192.168.0.1:49000", "/tr64desc.xml"),
    ],
)
def test_tr064_lives_on_its_own_port(base: str, path: str) -> None:
    rec = _Recorder(base)
    assert "FRITZ!Box 7590" in (FritzBox(rec).preflight() or "")  # type: ignore[arg-type]
    assert rec.paths == [path]


def test_preflight_says_how_to_switch_tr064_on() -> None:
    with pytest.raises(NetworkError) as err:
        FritzBox(FritzFake(tr064=False)).preflight()
    assert "Allow access for applications" in err.value.how


def test_a_description_with_a_dtd_is_refused() -> None:
    hostile = '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY a "aaaa">]><root>&a;</root>'
    with pytest.raises(RouterError) as err:
        FritzBox(FritzFake(description=hostile)).preflight()
    assert "DTD" in err.value.what


# ── reads ────────────────────────────────────────────────────────────────────
def test_status() -> None:
    d, _ = driver()
    status = d.status()
    assert status.uptime_s == 93784 and status.uptime_text == "1 days 02h:03m:04s"
    assert status.lan_ip == "192.168.0.1"
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.dns, status.wan.mac) == (
        "198.51.100.7",
        ["198.51.100.53", "198.51.100.54"],
        LAN,
    )
    assert status.extra["wan_connections"][0]["status"] == "Connected"
    assert status.router.macs[0] == LAN


def test_the_ppp_connection_is_used_when_the_ip_one_is_down() -> None:
    ppp = (
        "<service><serviceType>urn:dslforum-org:service:WANPPPConnection:1</serviceType>"
        "<controlURL>/upnp/control/wanpppconn1</controlURL></service>"
    )
    description = fixture_text("tr64desc.xml").replace("</serviceList>", ppp + "</serviceList>", 1)
    fake = FritzFake(description=description)
    fake.overrides[("WANIPConnection:1", "GetInfo")] = {
        "NewConnectionStatus": "Disconnected",
        "NewExternalIPAddress": "",
    }
    fake.overrides[("WANPPPConnection:1", "GetInfo")] = {
        "NewConnectionStatus": "Connected",
        "NewName": "pppoe",
        "NewExternalIPAddress": "198.51.100.9",
    }
    status = with_fake(fake).status()
    assert status.wan is not None and status.wan.ipv4 == "198.51.100.9"
    assert status.extra["wan_connections"][0]["name"] == "pppoe"


def test_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("router_cli.drivers.fritzbox.time.time", lambda: 1_000_000.0)
    d, _ = driver()
    by_mac = {x.mac: x for x in d.devices()}
    laptop, nas, phone, printer = (by_mac[f"02:00:00:00:10:0{n}"] for n in (1, 2, 3, 4))
    assert (laptop.interface, laptop.band, laptop.online, laptop.ip) == (
        "wifi",
        "2.4GHz",
        True,
        "192.168.0.20",
    )
    assert laptop.speed_kbps == 144_000 and laptop.hostname == "laptop"
    assert laptop.lease_expires == time.strftime(
        "%Y-%m-%dT%H:%M:%S", time.localtime(1_000_000 + 86000)
    )
    assert (nas.interface, nas.static_ip, nas.lease_expires, nas.band) == ("lan", True, None, None)
    assert (phone.interface, phone.online, phone.band) == ("wifi", False, None)  # 802.11, away
    assert (printer.ip, printer.online) == (None, False)


def test_devices_without_the_wifi_right_still_list_every_host() -> None:
    d, fake = driver()
    fake.faults[("WLANConfiguration:1", "GetTotalAssociations")] = 606
    devices = d.devices()
    assert len(devices) == 4
    assert {x.mac: x.band for x in devices}["02:00:00:00:10:01"] is None


def test_leases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("router_cli.drivers.fritzbox.time.time", lambda: 1_000_000.0)
    d, _ = driver()
    leases = {x.mac: x for x in d.leases()}
    assert set(leases) == {"02:00:00:00:10:01", "02:00:00:00:10:02", "02:00:00:00:10:03"}
    first = leases["02:00:00:00:10:01"]
    assert (first.kind, first.active) == ("dynamic", True)
    assert leases["02:00:00:00:10:02"].kind == "static"
    away = leases["02:00:00:00:10:03"]
    assert away.active is False and away.expires is None


def test_dhcp_area_has_the_pool_and_the_ip_only_reserved_list() -> None:
    d, _ = driver()
    assert d.read_area("dhcp") == {
        "enabled": True,
        "pool_start": "192.168.0.20",
        "pool_end": "192.168.0.200",
        "lease_time": None,
        "dns": ["192.168.0.1"],
        "domain": "fritz.box",
        "reserved_addresses": ["192.168.0.21", "192.168.0.22"],
    }
    assert d.read_area("lan") == {"ip": "192.168.0.1", "netmask": "255.255.255.0"}


def test_wifi_areas_split_bands_and_mark_the_guest_network() -> None:
    d, _ = driver()
    two = d.read_area("wifi-2g")
    assert (two["enabled"], two["ssid"], two["channel"], two["mode"]) == (
        True,
        "testnet-2g",
        6,
        "ax",
    )
    assert two["networks"] == [
        {"index": 1, "ssid": "testnet-2g", "enabled": True, "guest": False},
        {"index": 3, "ssid": "testnet-guest", "enabled": False, "guest": True},
    ]
    five = d.read_area("wifi-5g")
    assert (five["channel"], five["auto_channel"]) == (None, True)  # channel 0 = automatic
    with pytest.raises(UnsupportedError):
        d.read_area("wifi-6g")


def test_band_falls_back_to_the_channel_on_firmware_without_the_band_field() -> None:
    d, fake = driver()
    fake.overrides[("WLANConfiguration:1", "GetInfo")] = {
        "NewEnable": "1",
        "NewChannel": "11",
        "NewSSID": "a",
        "NewBSSID": "02:00:00:00:00:02",
    }
    assert d.read_area("wifi-2g")["ssid"] == "a"


def test_area_keys_are_read_only() -> None:
    d, _ = driver()
    for area in d.areas:
        keys = d.area_keys(area)
        assert keys and not any(k.writable for k in keys)


# ── what it must never do ────────────────────────────────────────────────────
def test_the_driver_is_read_only() -> None:
    assert Capability.RESERVE not in FritzBox.capabilities
    d, fake = driver()
    d.status()
    d.devices()
    d.leases()
    d.read_area("dhcp")
    assert {r.kind for r in fake.sent} == {"read"}
    with pytest.raises(UnsupportedError):
        d.plan_reserve(LAN, "192.168.0.50", None)
    with pytest.raises(UnsupportedError):
        d.reservations()


def test_the_wifi_passwords_are_never_requested() -> None:
    d, fake = driver()
    d.status()
    d.devices()
    for area in ("wifi-2g", "wifi-5g", "dhcp", "lan"):
        d.read_area(area)
    assert not any(action == "GetSecurityKeys" for _, action, _ in fake.calls)


def test_fixtures_are_synthetic_even_where_the_guard_regex_cannot_see() -> None:
    """boxinfo and the description carry the MAC as 12 bare hex digits (no colons)."""
    token_re = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")
    for path in FRITZ.iterdir():
        for token in token_re.findall(path.read_text()):
            assert token.lower().startswith("0200000000"), (path.name, token)


# ── through the CLI ──────────────────────────────────────────────────────────
@pytest.fixture
def cli_box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FritzFake:
    fake = FritzFake()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))

    def open_driver(args: Any) -> FritzBox:
        box = FritzBox(fake, creds("tester", "secret"))
        _common.track(box, args)
        return box

    monkeypatch.setattr(_common, "open_driver", open_driver)
    return fake


def test_read_commands_and_refused_writes(
    cli_box: FritzFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["router"]["macs"][0] == LAN and data["uptime_s"] == 93784
    for argv in (["devices"], ["leases"], ["dhcp"], ["lan"], ["wifi"], ["settings"]):
        assert cli.main([*argv, "--json"]) == 0, argv
        json.loads(capsys.readouterr().out)
    for argv in (
        ["reserve", "02:00:00:00:00:01", "192.168.0.9", "--dry-run"],
        ["dhcp", "set", "pool_start=192.168.0.30", "--dry-run"],
        ["reboot", "--dry-run"],
    ):
        assert cli.main(argv) == 6, argv  # unsupported by this driver
    capsys.readouterr()
    assert {r.kind for r in cli_box.sent} == {"read"}


def test_inventory_update_polls_a_fritzbox(
    cli_box: FritzFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["inventory", "update", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["seen"] == 4 and summary["router"]["driver"] == "fritzbox"


def test_router_login_checks_the_password_with_one_attempt_and_stores_by_mac(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FritzFake()
    fakelan.add("192.168.0.1", LAN, fake)
    argv = ["login", "--host", "192.168.0.1", "--user", "tester", "--password-stdin", "--json"]
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    assert cli.main(argv) == 8  # not logged in
    capsys.readouterr()
    assert fake.rejected_auths == 1 and credentials.entry(LAN) is None
    assert ":49000/tr64desc.xml" in fake.gets  # preflight looked before the prompt
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main(argv) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["driver"], data["user"], data["verified"]) == ("fritzbox", "tester", True)
    saved = credentials.entry(LAN)
    assert saved is not None and (saved.driver, saved.username) == ("fritzbox", "tester")


def test_detect_names_the_vendor(fakelan: FakeLan, capsys: pytest.CaptureFixture[str]) -> None:
    fakelan.add("192.168.0.1", LAN, FritzFake())
    assert cli.main(["detect", "--host", "192.168.0.1", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["driver"], data["model"], data["vendor"]) == ("fritzbox", "FRITZ!Box 7590", "AVM")


def test_login_looks_at_tr064_before_it_asks_for_the_password(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.add("192.168.0.1", LAN, FritzFake(tr064=False))

    def no_prompt(prompt: str = "") -> str:
        raise AssertionError("a password was asked for a box whose TR-064 is off")

    monkeypatch.setattr("getpass.getpass", no_prompt)
    assert cli.main(["login", "--host", "192.168.0.1", "--user", "tester"]) != 0
    assert "TR-064" in capsys.readouterr().err
    assert credentials.entry(LAN) is None
