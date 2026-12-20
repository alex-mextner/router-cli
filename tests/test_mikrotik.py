"""MikroTik RouterOS 7 over its REST API, against a synthetic RouterOS (tests/mikrotik_fakes)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pytest
from helpers import UbeeFake, UbusFake, creds
from mikrotik_fakes import MIKROTIK, RouterOSFake, tables

from router_cli._errors import (
    MissingTargetError,
    NotLoggedInError,
    RouterError,
    SafetyError,
    UsageError,
)
from router_cli.drivers import DRIVERS, detect
from router_cli.drivers import get as get_driver
from router_cli.drivers.base import Capability, execute
from router_cli.drivers.mikrotik import MikroTik, _path_fields, _resolve, _ros_seconds
from router_cli.http import HttpRequest, render_requests


def driver(
    fake: RouterOSFake | None = None, password: str = "secret"
) -> tuple[MikroTik, RouterOSFake]:
    fake = fake or RouterOSFake()
    return MikroTik(fake, creds("admin", password)), fake


# ── detection ────────────────────────────────────────────────────────────────
def test_detect_reads_only_the_landing_page() -> None:
    fake = RouterOSFake()
    assert detect(fake) == ("mikrotik", "MikroTik RouterOS 7.12.1")
    assert not fake.sent and "/rest" not in fake.gets  # GET-only, no REST call, no login


def test_probe_without_a_version_in_the_page() -> None:
    page = (MIKROTIK / "index.html").read_text().replace("RouterOS v7.12.1", "Welcome")

    class Bare(RouterOSFake):
        def get(self, path: str) -> str:
            return page

    assert MikroTik.probe(Bare()) == "MikroTik RouterOS"


def test_probe_ignores_other_vendors_and_error_pages() -> None:
    assert MikroTik.probe(UbeeFake(logged_in=False)) is None  # the Ubee login page
    assert MikroTik.probe(UbusFake({})) is None  # LuCI
    assert detect(UbusFake({})) == ("openwrt", "OpenWrt")  # and OpenWrt is not shadowed
    assert MikroTik.probe(RouterOSFake(rest_enabled=False)) is not None  # `/` is not REST
    assert list(DRIVERS).index("mikrotik") < list(DRIVERS).index("openwrt")
    assert get_driver("routeros") is MikroTik


# ── login and the Basic header ───────────────────────────────────────────────
def test_login_sends_basic_credentials_and_nothing_else() -> None:
    d, fake = driver()
    d.login("admin", "secret")
    request, bare = fake.sent  # the second asks the same without credentials (see below)
    assert (request.method, request.path, request.kind) == ("GET", "/rest/system/identity", "login")
    assert dict(request.headers)["Authorization"] == "Basic YWRtaW46c2VjcmV0"
    assert (bare.method, bare.path) == (request.method, request.path)
    assert d.session_active() and d.end_session() is False  # stateless: nothing to log out of


def test_wrong_password_is_a_login_error_and_leaves_no_session() -> None:
    d, _ = driver()
    with pytest.raises(NotLoggedInError) as err:
        d.login("admin", "wrong")
    assert "rest-api" in err.value.why and not d.session_active()
    d2, _ = driver(password="wrong")
    with pytest.raises(NotLoggedInError):
        d2.devices()


def test_no_stored_credentials() -> None:
    with pytest.raises(NotLoggedInError) as err:
        MikroTik(RouterOSFake(), None).status()
    assert "router login --driver mikrotik" in err.value.how


def test_rest_switched_off_points_at_https() -> None:
    fake = RouterOSFake(rest_enabled=False)
    fake.base_url = "http://10.7.0.1"
    d, _ = driver(fake)
    with pytest.raises(RouterError) as err:
        d.info()
    assert "--host https://10.7.0.1" in err.value.how and "rest-plain" in err.value.why
    fake.base_url = "https://10.7.0.1"  # already HTTPS: do not send the user in a circle
    with pytest.raises(RouterError) as err:
        d.info()
    assert "https://" not in err.value.how


# ── reads ────────────────────────────────────────────────────────────────────
def test_info_reports_the_bridge_mac_first_and_every_interface_once() -> None:
    d, _ = driver()
    info = d.info()
    assert (info.model, info.vendor, info.serial) == ("C52iG-5HaxD2HaxD", "MikroTik", "SYN0000001")
    assert info.firmware == "RouterOS 7.12.1 (stable)" and info.hardware == "hAP ax^2"
    assert info.macs == [
        "02:00:00:00:10:01",  # the bridge carries the LAN address, and the vlan copies it
        "02:00:00:00:10:02",
        "02:00:00:00:10:03",
        "02:00:00:00:10:04",
        "02:00:00:00:10:05",
    ]  # no loopback 00:..:00


def test_info_primary_mac_follows_the_lan_address_not_the_interface_order() -> None:
    data = tables()
    for row in data["ip/address"]:
        if row["interface"] == "bridge":
            row["interface"] = row["actual-interface"] = "ether2"
    d, _ = driver(RouterOSFake(data))
    assert d.info().macs[0] == "02:00:00:00:10:03"


def test_chr_without_routerboard_falls_back_to_the_board_name() -> None:
    data = tables()
    del data["system/routerboard"]
    data["system/resource"]["board-name"] = "CHR"
    info = driver(RouterOSFake(data))[0].info()
    assert (info.model, info.serial, info.hardware) == ("CHR", "", "CHR")


def test_status_wan_lan_and_uptime() -> None:
    d, _ = driver()
    status = d.status()
    assert status.uptime_s == 788645 and status.uptime_text == "9 days 03h:04m:05s"
    assert status.lan_ip == "10.7.0.1"
    wan = status.wan
    assert wan is not None
    assert (wan.ipv4, wan.netmask, wan.gateway) == ("10.99.0.20", "255.255.255.0", "10.99.0.1")
    assert wan.dns == ["10.99.0.2", "10.99.0.3"] and wan.mac == "02:00:00:00:10:02"
    assert wan.lease_time_s is None  # `expires-after` is time left, not the lease length
    assert status.extra["identity"] == "synthetic-router"
    assert status.extra["memory"] == {"free": 687116288, "total": 1073741824}
    (neighbor,) = status.extra["neighbors"]
    assert neighbor["identity"] == "switch-lab" and neighbor["mac"] == "02:00:00:00:40:01"
    assert d.uptime_s() == 788645


def test_wan_without_a_dhcp_client_comes_from_the_default_route() -> None:
    data = tables()
    data["ip/dhcp-client"] = []
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None
    assert (wan.ipv4, wan.netmask, wan.gateway) == ("10.99.0.20", "255.255.255.0", "10.99.0.1")


def test_devices_merge_arp_leases_and_wifi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("router_cli.drivers.mikrotik.time.time", lambda: 1_000_000.0)
    d, _ = driver()
    devices = {x.mac: x for x in d.devices()}
    assert set(devices) == {
        "02:00:00:00:21:01",
        "02:00:00:00:21:02",
        "02:00:00:00:21:03",
        "02:00:00:00:21:07",
    }  # not: the uplink's gateway, the router itself, a failed or invalid ARP row, an idle static
    nas = devices["02:00:00:00:21:01"]
    assert (nas.ip, nas.interface, nas.hostname, nas.lease_expires) == (
        "10.7.0.21",
        "lan",
        "nas-host",
        datetime.fromtimestamp(1_000_000 + 492).strftime("%Y-%m-%dT%H:%M:%S"),  # 8m12s left
    )
    phone = devices["02:00:00:00:21:02"]
    assert (phone.interface, phone.band, phone.rssi_dbm, phone.connected_s) == (
        "wifi",
        "5GHz",
        -48,
        3723,
    )
    assert (phone.ip, phone.hostname) == ("10.7.0.101", "phone")
    tablet = devices["02:00:00:00:21:03"]
    assert (tablet.band, tablet.rssi_dbm, tablet.online) == ("2.4GHz", -61, True)
    sensor = devices["02:00:00:00:21:07"]  # Wi-Fi only: the registration row names it
    assert (sensor.ip, sensor.hostname, sensor.band) == ("10.7.0.107", "sensor", "2.4GHz")


def test_devices_from_the_legacy_wireless_package() -> None:
    d, _ = driver(RouterOSFake(tables(legacy_wireless=True)))
    devices = {x.mac: x for x in d.devices()}
    phone = devices["02:00:00:00:21:02"]
    assert (phone.interface, phone.band, phone.rssi_dbm, phone.speed_kbps) == (
        "wifi",
        "5GHz",  # wlan2 has no band name, only its frequency
        -62,
        866700,
    )
    tablet = devices["02:00:00:00:21:03"]
    assert (tablet.band, tablet.rssi_dbm, tablet.connected_s) == ("2.4GHz", -71, 1800)


def test_leases_and_reservations() -> None:
    d, _ = driver()
    leases = {x.mac: x for x in d.leases()}
    assert leases["02:00:00:00:21:01"].kind == "reservation"
    assert leases["02:00:00:00:21:02"].kind == "dynamic" and leases["02:00:00:00:21:02"].active
    idle = leases["02:00:00:00:21:04"]
    assert (idle.ip, idle.active, idle.hostname) == ("10.7.0.40", False, "printer")
    assert [(r.mac, r.ip, r.name, r.slot) for r in d.reservations()] == [
        ("02:00:00:00:21:01", "10.7.0.21", "nas", "*1"),
        ("02:00:00:00:21:04", "10.7.0.40", "printer", "*4"),
    ]  # the disabled static lease is not in effect


def test_capabilities_are_what_the_driver_does() -> None:
    assert MikroTik.capabilities == {
        Capability.STATUS,
        Capability.DEVICES,
        Capability.LEASES,
        Capability.RESERVE,
        Capability.LOGIN,
        Capability.RAW,
    }


def test_raw_get_is_read_only() -> None:
    d, fake = driver()
    assert json.loads(d.raw_get("ip/neighbor"))[0]["identity"] == "switch-lab"
    assert json.loads(d.raw_get("/rest/system/identity")) == {"name": "synthetic-router"}
    with pytest.raises(SafetyError):
        d.raw_get("/rest/system/reboot")
    assert not fake.writes()


# ── write plans ──────────────────────────────────────────────────────────────
def test_reserve_new_address_is_one_put_and_planning_sends_nothing() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:09", "10.7.0.90", "Camera")
    (put,) = plan.requests
    assert (put.method, put.path, put.kind) == ("PUT", "/rest/ip/dhcp-server/lease", "write")
    assert put.json_body == {
        "address": "10.7.0.90",
        "mac-address": "02:00:00:00:21:09",
        "comment": "Camera",
    }
    assert plan.verified is False and not plan.destructive
    assert not fake.writes()
    assert "Authorization" not in json.dumps(put.to_dict(fake.base_url))  # never in dry-run text


def test_reserve_turns_the_live_lease_static_in_place() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", None)
    make_static, patch = plan.requests
    assert (make_static.method, make_static.path) == (
        "POST",
        "/rest/ip/dhcp-server/lease/make-static",
    )
    assert make_static.json_body == {"numbers": "*2"}
    assert (patch.method, patch.path, patch.json_body) == (
        "PATCH",
        "/rest/ip/dhcp-server/lease/*2",
        {"address": "10.7.0.50"},
    )
    assert not [r for r in plan.requests if r.method == "DELETE"]  # no lease is ever dropped
    execute(plan, fake)
    assert ("02:00:00:00:21:02", "10.7.0.50") in [(r.mac, r.ip) for r in d.reservations()]
    assert len([x for x in d.leases() if x.mac == "02:00:00:00:21:02"]) == 1


def test_reserve_the_address_a_client_already_has_is_only_make_static() -> None:
    d, _ = driver()
    (make_static,) = d.plan_reserve("02:00:00:00:21:02", "10.7.0.101", None).requests
    assert make_static.path.endswith("/make-static")


def test_a_failed_make_static_leaves_the_lease_alone() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", None)
    fake.data["ip/dhcp-server/lease"] = [
        r for r in fake.data["ip/dhcp-server/lease"] if r[".id"] != "*2"
    ]  # the lease expired after planning
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not [r for r in fake.writes() if r.method in ("DELETE", "PUT")]


def test_reserve_with_one_static_lease_per_server_picks_the_one_for_that_address() -> None:
    data = tables()
    data["ip/dhcp-server/lease"].append(
        {
            ".id": "*A",
            "address": "10.8.0.21",
            "mac-address": "02:00:00:00:21:01",
            "server": "dhcp2",
            "dynamic": "false",
            "disabled": "false",
            "status": "waiting",
        }
    )
    d, _ = driver(RouterOSFake(data))
    assert not d.plan_reserve("02:00:00:00:21:01", "10.8.0.21", None).steps  # already so
    (patch,) = d.plan_reserve("02:00:00:00:21:01", "10.8.0.21", "second").requests
    assert patch.path.endswith("/*A")
    with pytest.raises(UsageError) as err:
        d.plan_reserve("02:00:00:00:21:01", "10.8.0.99", None)  # which of the two to move?
    assert "dhcp1" in err.value.what and "dhcp2" in err.value.what


def test_reserve_changes_an_existing_static_lease_with_patch() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:01", "10.7.0.22", "NAS")
    (patch,) = plan.requests
    assert (patch.method, patch.path) == ("PATCH", "/rest/ip/dhcp-server/lease/*1")
    assert patch.json_body == {"address": "10.7.0.22", "comment": "NAS"}
    execute(plan, fake)
    assert d.reservations()[0].ip == "10.7.0.22"
    again = d.plan_reserve("02:00:00:00:21:01", "10.7.0.22", "NAS")
    assert not again.steps and "nothing to do" in again.summary


def test_reserve_reenables_a_disabled_static_lease() -> None:
    d, _ = driver()
    (patch,) = d.plan_reserve("02:00:00:00:21:06", "10.7.0.41", None).requests
    assert patch.json_body == {"disabled": "no"}


def test_reserve_refuses_an_address_reserved_for_someone_else() -> None:
    d, _ = driver()
    with pytest.raises(UsageError) as err:
        d.plan_reserve("02:00:00:00:21:09", "10.7.0.21", None)
    assert "02:00:00:00:21:01" in err.value.what
    with pytest.raises(UsageError):
        d.plan_reserve("02:00:00:00:21:09", "not-an-ip", None)


def test_unreserve_is_destructive_and_needs_a_static_lease() -> None:
    d, fake = driver()
    plan = d.plan_unreserve("02:00:00:00:21:04")
    (delete,) = plan.requests
    assert plan.destructive and (delete.method, delete.path) == (
        "DELETE",
        "/rest/ip/dhcp-server/lease/*4",
    )
    execute(plan, fake)
    assert [r.mac for r in d.reservations()] == ["02:00:00:00:21:01"]
    with pytest.raises(MissingTargetError):
        d.plan_unreserve("02:00:00:00:21:02")  # only a dynamic lease: not a reservation


def test_a_record_id_that_is_not_an_id_never_reaches_a_path() -> None:
    data: dict[str, Any] = tables()
    data["ip/dhcp-server/lease"][0][".id"] = "../../system/reboot"
    d, _ = driver(RouterOSFake(data))
    assert all(r.slot != "../../system/reboot" for r in d.reservations())
    with pytest.raises(MissingTargetError):
        d.plan_unreserve("02:00:00:00:21:01")


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("1w2d3h4m5s", 788645),
        ("5s", 5),
        ("1d7h44m20s", 114260),
        ("00:01:05", 65),
        ("2d00:00:30", 172830),
        ("never", None),
        ("", None),
        ("12x", None),
    ],
)
def test_routeros_durations(text: str, seconds: int | None) -> None:
    assert _ros_seconds(text) == seconds


def test_reserve_warns_when_another_client_holds_the_address_now() -> None:
    d, _ = driver()
    plan = d.plan_reserve("02:00:00:00:21:09", "10.7.0.101", None)
    assert any("02:00:00:00:21:02" in note for note in plan.notes)


def test_a_stale_arp_entry_does_not_beat_the_bound_lease() -> None:
    data = tables()
    for row in data["ip/arp"]:
        if row.get("mac-address") == "02:00:00:00:21:02":
            row["address"] = "10.7.0.55"  # the phone renewed at .101; ARP still has the old one
    devices = {x.mac: x for x in driver(RouterOSFake(data))[0].devices()}
    assert devices["02:00:00:00:21:02"].ip == "10.7.0.101"


def test_static_uplink_gateway_is_not_a_lan_client() -> None:
    data = tables()
    data["ip/dhcp-client"] = []
    data["ip/address"][0]["dynamic"] = "false"
    d, _ = driver(RouterOSFake(data))
    assert "02:00:00:00:30:01" not in {x.mac for x in d.devices()}  # ARP row of the gateway
    assert d.status().lan_ip == "10.7.0.1"  # not the uplink's own private address
    assert d.info().macs[0] == "02:00:00:00:10:01"  # the bridge, not ether1


def test_a_disabled_dhcp_client_does_not_hide_its_bridge() -> None:
    data = tables()
    data["ip/dhcp-client"] = [
        {"interface": "bridge", "status": "stopped", "disabled": "true", "gateway": "10.7.0.1"}
    ]
    macs = {x.mac for x in driver(RouterOSFake(data))[0].devices()}
    assert "02:00:00:00:21:01" in macs


def test_pppoe_uplink_comes_from_the_route_and_the_tunnel_address() -> None:
    data = tables()
    data["ip/dhcp-client"] = []
    data["ip/route"][0].update({"gateway": "pppoe-out1", "immediate-gw": "pppoe-out1"})
    data["ip/address"][0].update({"address": "10.99.0.20/32", "interface": "pppoe-out1"})
    data["ip/address"][0]["actual-interface"] = "pppoe-out1"
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None
    assert (wan.ipv4, wan.netmask, wan.gateway) == ("10.99.0.20", "255.255.255.255", None)


@pytest.mark.parametrize("prefix", ["33", "x", ""])
def test_a_malformed_prefix_gives_no_netmask_instead_of_a_traceback(prefix: str) -> None:
    data = tables()
    data["ip/dhcp-client"][0]["address"] = f"10.99.0.20/{prefix}"
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and wan.ipv4 == "10.99.0.20" and wan.netmask is None
    data["ip/dhcp-client"] = []
    data["ip/address"][0]["address"] = f"10.99.0.20/{prefix}"
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and wan.ipv4 == "10.99.0.20" and wan.netmask is None


def test_login_needs_a_routeros_identity_answer() -> None:
    class Proxy(RouterOSFake):
        def send(self, request: HttpRequest) -> str:
            return "{}"  # a generic 200 from something that is not RouterOS

    d = MikroTik(Proxy(), creds("admin", "secret"))
    with pytest.raises(RouterError):
        d.login("admin", "secret")
    assert not d.session_active()


def test_a_forbidden_menu_is_an_error_not_missing_data() -> None:
    fake = RouterOSFake(forbidden=frozenset({"interface/wifi/registration-table"}))
    d, _ = driver(fake)
    with pytest.raises(RouterError) as err:
        d.devices()
    assert "HTTP 403" in err.value.what
    data = tables()
    del data["interface/wifi/registration-table"]  # a menu that is simply absent: no clients
    assert driver(RouterOSFake(data))[0].devices()


def test_raw_get_redacts_secrets_in_every_spelling() -> None:
    data = tables()
    data["interface/wireguard"] = [
        {"name": "wg0", "private-key": 'abc"def', "public-key": "PUBVALUE", "listen-port": "13231"}
    ]
    data["ppp/secret"] = [{"name": "u", "password": 'p"w', "caller-id": "x"}]
    d, _ = driver(RouterOSFake(data))
    out = d.raw_get("interface/wireguard") + d.raw_get("ppp/secret")
    assert "abc" not in out and "def" not in out and 'p"w' not in out and "PUBVALUE" not in out
    assert "13231" in out and "wg0" in out


def test_a_management_dhcp_client_is_not_the_wan() -> None:
    data = tables()
    data["ip/dhcp-client"].insert(
        0,
        {
            "interface": "ether2",
            "status": "bound",
            "address": "192.0.2.77/24",
            "gateway": "192.0.2.1",
            "add-default-route": "no",
            "disabled": "false",
        },
    )
    d, _ = driver(RouterOSFake(data))
    wan = d.status().wan
    assert wan is not None and wan.ipv4 == "10.99.0.20"
    assert d._uplink().interfaces == {"ether1"}  # ether2's clients stay visible


def test_the_wan_fallback_takes_gateway_and_address_from_the_same_route() -> None:
    data = tables()
    data["ip/dhcp-client"] = []
    data["ip/route"] = [
        {
            "dst-address": "0.0.0.0/0",
            "immediate-gw": "10.88.0.1%ether2",
            "distance": "2",
            "active": "true",
        },
        {
            "dst-address": "0.0.0.0/0",
            "immediate-gw": "10.99.0.1%ether1",
            "distance": "1",
            "active": "true",
        },
    ]
    for route in data["ip/route"]:
        route["active"] = "true"
        route["routing-table"] = "main"
    data["ip/address"].insert(
        0, {"address": "10.88.0.9/24", "interface": "ether2", "dynamic": "false"}
    )
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and (wan.ipv4, wan.gateway) == ("10.99.0.20", "10.99.0.1")


def test_digits_that_are_not_ascii_do_not_crash() -> None:
    data = tables()
    data["system/resource"]["cpu-load"] = "\u00b2"
    data["ip/dhcp-client"][0]["address"] = "10.99.0.20/\u00b2"
    status = driver(RouterOSFake(data))[0].status()
    assert status.extra["cpu_load_percent"] is None
    assert status.wan is not None and status.wan.netmask is None


def test_editing_a_static_lease_to_an_address_in_use_says_so() -> None:
    d, _ = driver()
    plan = d.plan_reserve("02:00:00:00:21:01", "10.7.0.101", None)
    assert plan.steps and any("02:00:00:00:21:02" in note for note in plan.notes)


def test_reserve_picks_the_dynamic_lease_that_has_the_address() -> None:
    data = tables()
    data["ip/dhcp-server/lease"].append(
        {
            ".id": "*B",
            "address": "10.8.0.101",
            "mac-address": "02:00:00:00:21:02",
            "server": "dhcp2",
            "status": "bound",
            "dynamic": "true",
            "disabled": "false",
        }
    )
    d, _ = driver(RouterOSFake(data))
    make_static = d.plan_reserve("02:00:00:00:21:02", "10.8.0.101", None).requests[0]
    assert make_static.json_body == {"numbers": "*B"}
    with pytest.raises(UsageError) as err:  # two bound leases, neither at the address asked
        d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", None)
    assert "dhcp1" in err.value.what and "dhcp2" in err.value.what


@pytest.mark.parametrize("code", [429, 503])
def test_a_transient_failure_of_an_optional_menu_is_not_missing_data(code: int) -> None:
    class Flaky(RouterOSFake):
        def send(self, request: HttpRequest) -> str:
            if request.path.endswith("registration-table"):
                raise RouterError(what=f"GET {request.path} answered HTTP {code}", why="busy")
            return super().send(request)

    with pytest.raises(RouterError):
        driver(Flaky())[0].devices()


def test_a_luci_page_that_says_routeros_in_its_title_is_not_a_mikrotik() -> None:
    class Luci(RouterOSFake):
        def get(self, path: str) -> str:
            return (
                "<html><head><title>RouterOS gateway - LuCI</title></head>"
                '<link href="/luci-static/bootstrap/cascade.css"></html>'
            )

    assert MikroTik.probe(Luci()) is None


def test_raw_get_redacts_an_snmp_community_name() -> None:
    data = tables()
    data["snmp/community"] = [{"name": "s3cr3t-community", "addresses": "10.7.0.0/24"}]
    out = driver(RouterOSFake(data))[0].raw_get("snmp/community")
    assert "s3cr3t" not in out and "10.7.0.0/24" in out


def test_a_dual_wan_reports_the_client_on_the_best_route() -> None:
    data = tables()
    backup = {
        "interface": "ether2",
        "status": "bound",
        "address": "192.0.2.77/24",
        "gateway": "192.0.2.1",
        "disabled": "false",
    }
    data["ip/dhcp-client"].insert(0, backup)  # listed first, but its route is not the best
    data["ip/route"].append(
        {"dst-address": "0.0.0.0/0", "immediate-gw": "192.0.2.1%ether2", "distance": "5"}
    )
    data["ip/route"][-1].update({"active": "true", "routing-table": "main"})
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and wan.ipv4 == "10.99.0.20"


def test_routeros_6_is_refused_before_a_password_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    class V6(RouterOSFake):
        def get(self, path: str) -> str:
            return super().get(path).replace("v7.12.1", "v6.49.10")

    with pytest.raises(RouterError) as err:
        MikroTik(V6(), None).preflight()
    assert "6.49.10" in err.value.what
    assert MikroTik(RouterOSFake(), None).preflight() == "RouterOS 7.12.1"


def test_a_sub_second_uptime_is_unknown_not_zero() -> None:
    data = tables()
    data["system/resource"]["uptime"] = "500ms"
    d, _ = driver(RouterOSFake(data))
    assert d.uptime_s() is None and d.status().uptime_s is None


def test_a_static_lease_on_one_server_does_not_hide_the_dynamic_one_at_the_address() -> None:
    data = tables()
    data["ip/dhcp-server/lease"].append(
        {
            ".id": "*C",
            "address": "10.8.0.30",
            "mac-address": "02:00:00:00:21:03",
            "server": "dhcp2",
            "dynamic": "false",
            "disabled": "false",
            "status": "waiting",
        }
    )
    d, _ = driver(RouterOSFake(data))
    first = d.plan_reserve("02:00:00:00:21:03", "10.7.0.102", None).requests[0]
    assert first.path.endswith("/make-static") and first.json_body == {"numbers": "*3"}


def test_raw_get_redacts_scripts_and_container_env_values() -> None:
    data = tables()
    data["system/script"] = [{"name": "ddns", "source": "/tool fetch password=hunter2"}]
    data["container/envs"] = [{"key": "DB_PASSWORD", "value": "hunter3"}]
    data["snmp"] = [{"trap-community": "hunter4", "enabled": "true"}]
    d, _ = driver(RouterOSFake(data))
    out = d.raw_get("system/script") + d.raw_get("container/envs") + d.raw_get("snmp")
    assert "hunter" not in out and "ddns" in out and "enabled" in out


def test_a_pppoe_primary_is_not_replaced_by_a_dhcp_backup_in_status() -> None:
    data = tables()
    data["ip/dhcp-client"] = [
        {
            "interface": "ether2",
            "status": "bound",
            "address": "192.0.2.77/24",
            "gateway": "192.0.2.1",
            "disabled": "false",
        }
    ]
    data["ip/route"] = [
        {
            "dst-address": "0.0.0.0/0",
            "immediate-gw": "pppoe-out1",
            "distance": "1",
            "active": "true",
            "routing-table": "main",
        },
        {
            "dst-address": "0.0.0.0/0",
            "immediate-gw": "192.0.2.1%ether2",
            "distance": "5",
            "active": "true",
            "routing-table": "main",
        },
    ]
    data["ip/address"].insert(
        0, {"address": "10.99.9.9/32", "interface": "pppoe-out1", "dynamic": "true"}
    )
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and wan.ipv4 == "10.99.9.9"


def test_wifi_clients_on_the_wifiwave2_package_are_found() -> None:
    data = tables()
    data["interface/wifiwave2/registration-table"] = data.pop("interface/wifi/registration-table")
    devices = {x.mac: x for x in driver(RouterOSFake(data))[0].devices()}
    assert devices["02:00:00:00:21:02"].band == "5GHz"
    assert "02:00:00:00:21:07" in devices


def test_a_json_null_is_not_an_empty_lease_table() -> None:
    data = tables()
    data["ip/dhcp-server/lease"] = None
    d, _ = driver(RouterOSFake(data))
    with pytest.raises(RouterError):
        d.plan_reserve("02:00:00:00:21:09", "10.7.0.90", None)
    with pytest.raises(RouterError):
        d.reservations()


def test_the_login_hint_keeps_the_scheme_of_the_host_in_use() -> None:
    d, _ = driver(password="wrong")
    with pytest.raises(NotLoggedInError) as err:
        d.devices()
    assert "--host https://10.7.0.1" in err.value.how


def test_a_static_lease_on_all_servers_covers_the_dynamic_lease_too() -> None:
    data = tables()
    data["ip/dhcp-server/lease"].append(
        {
            ".id": "*D",
            "address": "10.7.0.90",
            "mac-address": "02:00:00:00:21:02",
            "server": "all",
            "dynamic": "false",
            "disabled": "false",
            "status": "waiting",
        }
    )
    d, _ = driver(RouterOSFake(data))
    # the phone is bound at .101 but already has a static lease (server all): move that one
    (patch,) = d.plan_reserve("02:00:00:00:21:02", "10.7.0.101", None).requests
    assert (patch.method, patch.path) == ("PATCH", "/rest/ip/dhcp-server/lease/*D")


def test_a_disabled_static_lease_is_not_listed_as_a_lease() -> None:
    d, _ = driver()
    assert "02:00:00:00:21:06" not in {x.mac for x in d.leases()}


def test_the_dry_run_of_a_removal_shows_no_content_type() -> None:
    d, fake = driver()
    (delete,) = d.plan_unreserve("02:00:00:00:21:04").requests
    assert "Content-Type" not in render_requests([delete], fake.base_url, False)
    assert "content_type" not in delete.to_dict(fake.base_url)


def test_a_static_and_a_live_lease_on_different_servers_with_neither_at_the_address() -> None:
    data = tables()
    data["ip/dhcp-server/lease"].append(
        {
            ".id": "*C",
            "address": "10.8.0.30",
            "mac-address": "02:00:00:00:21:03",
            "server": "dhcp2",
            "dynamic": "false",
            "disabled": "false",
            "status": "waiting",
        }
    )
    d, _ = driver(RouterOSFake(data))
    with pytest.raises(UsageError):
        d.plan_reserve("02:00:00:00:21:03", "10.7.0.60", None)


def test_a_record_that_is_not_an_object_is_a_malformed_table() -> None:
    data = tables()
    data["ip/dhcp-server/lease"] = [None]
    with pytest.raises(RouterError):
        driver(RouterOSFake(data))[0].plan_reserve("02:00:00:00:21:09", "10.7.0.90", None)


def test_a_lease_that_does_not_say_it_is_static_is_never_a_removal_target() -> None:
    data = tables()
    del data["ip/dhcp-server/lease"][3]["dynamic"]
    with pytest.raises(MissingTargetError):
        driver(RouterOSFake(data))[0].plan_unreserve("02:00:00:00:21:04")


def test_a_static_lease_lists_its_own_address_not_the_old_live_one() -> None:
    data = tables()
    data["ip/dhcp-server/lease"][0]["address"] = "10.7.0.22"  # moved; the client still has .21
    leases = {x.mac: x for x in driver(RouterOSFake(data))[0].leases()}
    assert leases["02:00:00:00:21:01"].ip == "10.7.0.22"


# ── the plan is checked again just before it writes ──────────────────────────
LEASES = "ip/dhcp-server/lease"


def _lease(fake: RouterOSFake, ident: str) -> dict[str, str]:
    return next(r for r in fake.data[LEASES] if r[".id"] == ident)


def test_unreserve_aborts_when_the_record_now_belongs_to_another_client() -> None:
    d, fake = driver()
    plan = d.plan_unreserve("02:00:00:00:21:04")
    _lease(fake, "*4")["mac-address"] = "02:00:00:00:21:77"  # an admin re-used the record
    with pytest.raises(RouterError) as err:
        execute(plan, fake)
    assert "changed" in err.value.what
    assert not fake.writes() and _lease(fake, "*4")["mac-address"] == "02:00:00:00:21:77"


def test_unreserve_aborts_when_the_address_changed_or_the_lease_went_dynamic() -> None:
    d, fake = driver()
    plan = d.plan_unreserve("02:00:00:00:21:04")
    _lease(fake, "*4")["address"] = "10.7.0.44"
    with pytest.raises(RouterError):
        execute(plan, fake)
    _lease(fake, "*4")["address"] = "10.7.0.40"
    _lease(fake, "*4")["dynamic"] = "true"
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not fake.writes()


def test_unreserve_aborts_when_the_record_is_gone() -> None:
    d, fake = driver()
    plan = d.plan_unreserve("02:00:00:00:21:04")
    fake.data[LEASES] = [r for r in fake.data[LEASES] if r[".id"] != "*4"]
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not fake.writes()


def test_unreserve_with_two_leases_checks_each_record_before_its_delete() -> None:
    data = tables()
    data[LEASES].append(
        {
            ".id": "*A",
            "address": "10.8.0.40",
            "mac-address": "02:00:00:00:21:04",
            "server": "dhcp2",
            "dynamic": "false",
            "disabled": "false",
            "status": "waiting",
        }
    )

    class Racing(RouterOSFake):
        def _write(self, request: HttpRequest, menu: str, record: str | None) -> str:
            answer = super()._write(request, menu, record)
            if request.method == "DELETE" and record == "*4":  # between the two DELETEs
                _lease(self, "*A")["mac-address"] = "02:00:00:00:21:77"
            return answer

    d, fake = driver(Racing(data))
    plan = d.plan_unreserve("02:00:00:00:21:04")
    assert len(plan.requests) == 2
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert [r.path for r in fake.writes()] == ["/rest/ip/dhcp-server/lease/*4"]
    assert _lease(fake, "*A")["mac-address"] == "02:00:00:00:21:77"  # the other client's survives


def test_reserve_update_aborts_when_the_record_changed_after_planning() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:01", "10.7.0.22", "NAS")
    _lease(fake, "*1")["mac-address"] = "02:00:00:00:21:77"
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not fake.writes()


def test_reserve_make_static_aborts_when_the_live_lease_changed_after_planning() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", None)
    _lease(fake, "*2")["mac-address"] = "02:00:00:00:21:77"  # the id went to another client
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not fake.writes() and _lease(fake, "*2")["dynamic"] == "true"
    _lease(fake, "*2")["mac-address"] = "02:00:00:00:21:02"
    _lease(fake, "*2")["address"] = "10.7.0.111"  # it renewed at another address
    with pytest.raises(RouterError):
        execute(plan, fake)
    assert not fake.writes()


def test_reserve_make_static_still_runs_both_steps_when_nothing_changed() -> None:
    d, fake = driver()
    execute(d.plan_reserve("02:00:00:00:21:02", "10.7.0.50", "Phone"), fake)
    assert [r.method for r in fake.writes()] == ["POST", "PATCH"]


def test_reserve_add_aborts_when_a_lease_for_the_mac_or_the_address_appeared() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:21:09", "10.7.0.90", "Camera")
    fake.data[LEASES].append(
        {
            ".id": "*B",
            "address": "10.7.0.91",
            "mac-address": "02:00:00:00:21:09",
            "dynamic": "false",
            "disabled": "false",
        }
    )  # an admin reserved the camera meanwhile
    with pytest.raises(RouterError):
        execute(plan, fake)
    fake.data[LEASES].pop()
    fake.data[LEASES].append(
        {
            ".id": "*C",
            "address": "10.7.0.90",
            "mac-address": "02:00:00:00:21:55",
            "dynamic": "false",
            "disabled": "false",
        }
    )  # or gave the address to someone else
    with pytest.raises((RouterError, UsageError)):  # a refusal that names the new owner
        execute(plan, fake)
    assert not fake.writes()


# ── login: the answer must come from the origin that was asked ───────────────
def test_login_rejects_an_answer_that_ignores_the_credentials() -> None:
    class Impostor(RouterOSFake):
        """What a redirect to another origin looks like: the transport strips the Authorization
        header there, and the other server answers a JSON object with a name anyway."""

        def send(self, request: HttpRequest) -> str:
            self.sent.append(request)
            return '{"name": "somebody-else"}'

    fake = Impostor()
    d = MikroTik(fake, creds("admin", "secret"))
    with pytest.raises(RouterError):
        d.login("admin", "secret")
    assert not d.session_active()


def test_the_credential_free_probe_of_a_login_carries_no_authorization() -> None:
    d, fake = driver()
    d.login("admin", "secret")
    bare = [r for r in fake.sent if "Authorization" not in dict(r.headers)]
    assert len(bare) == 1 and bare[0].method == "GET" and bare[0].kind == "login"


# ── raw get: redaction follows the resolved path and the content ─────────────
@pytest.mark.parametrize(
    "path",
    ["ip/./dhcp-client", "ip/dhcp-server/../dhcp-client", "ip//dhcp-client", "ip/%64hcp-client"],
)
def test_raw_get_refuses_a_path_that_is_not_written_plainly(path: str) -> None:
    d, fake = driver()
    with pytest.raises(UsageError):
        d.raw_get(path)
    assert not [r for r in fake.sent if r.path.startswith("/rest/ip")]


def test_raw_get_redacts_by_the_menu_it_resolves_to() -> None:
    data = tables()
    data["ip/dhcp-client"][0]["script"] = ":log info hunter2"
    d, _ = driver(RouterOSFake(data))
    for typed in ("/ip/dhcp-client/", "rest/ip/dhcp-client", "/rest/ip/dhcp-client?disabled=false"):
        assert "hunter2" not in d.raw_get(typed), typed


def test_raw_get_redacts_scripts_whatever_the_menu_is_called() -> None:
    data = tables()
    data["tool/traffic-monitor"] = [{"name": "tm", "on-event": ":log info hunter2"}]
    data["ip/neighbor"] = [
        {"name": "hunter3", "addresses": "10.7.0.0/24", "read-access": "yes", "write-access": "no"}
    ]  # a community table, served where a path-rewriting proxy put it
    d, _ = driver(RouterOSFake(data))
    out = d.raw_get("tool/traffic-monitor") + d.raw_get("ip/neighbor")
    assert "hunter" not in out and "tm" in out and "10.7.0.0/24" in out


# ── duplicate leases for one MAC and address on different servers ────────────
def _second_server(row: dict[str, str], **changes: str) -> dict[str, str]:
    return {**row, ".id": "*D", "server": "dhcp2", **changes}


def test_two_live_leases_at_the_requested_address_are_ambiguous() -> None:
    data = tables()
    data[LEASES].append(_second_server(data[LEASES][1]))
    d, _ = driver(RouterOSFake(data))
    with pytest.raises(UsageError) as err:
        d.plan_reserve("02:00:00:00:21:02", "10.7.0.101", None)
    assert "dhcp1" in err.value.what and "dhcp2" in err.value.what


def test_two_static_leases_at_the_address_that_need_a_change_are_ambiguous() -> None:
    data = tables()
    data[LEASES].append(_second_server(data[LEASES][0], status="waiting"))
    d, _ = driver(RouterOSFake(data))
    with pytest.raises(UsageError) as err:
        d.plan_reserve("02:00:00:00:21:01", "10.7.0.21", "renamed")
    assert "dhcp1" in err.value.what and "dhcp2" in err.value.what
    assert not d.plan_reserve("02:00:00:00:21:01", "10.7.0.21", "nas").steps  # nothing to change


# ── static WAN address ───────────────────────────────────────────────────────
def _static_uplink() -> dict[str, Any]:
    data = tables()
    data["ip/dhcp-client"] = []
    data["ip/address"] = [
        {
            "address": "192.168.100.2/24",  # the modem's admin network, first on the interface
            "interface": "ether1",
            "actual-interface": "ether1",
            "dynamic": "false",
            "disabled": "false",
            "invalid": "false",
        },
        *data["ip/address"],
    ]
    return data


def test_a_static_wan_address_is_the_one_on_the_gateways_network() -> None:
    wan = driver(RouterOSFake(_static_uplink()))[0].status().wan
    assert wan is not None and (wan.ipv4, wan.netmask, wan.gateway) == (
        "10.99.0.20",
        "255.255.255.0",
        "10.99.0.1",
    )


def test_a_static_wan_address_is_not_guessed_when_no_address_reaches_the_gateway() -> None:
    data = _static_uplink()
    data["ip/address"] = data["ip/address"][:1] + data["ip/address"][2:]  # only the modem's
    wan = driver(RouterOSFake(data))[0].status().wan
    assert wan is not None and wan.ipv4 is None and wan.gateway == "10.99.0.1"


# ── an out-of-range lease time ───────────────────────────────────────────────
def test_a_lease_time_beyond_the_calendar_does_not_abort_the_listing() -> None:
    data = tables()
    data[LEASES][1]["expires-after"] = "1000000w"
    d, _ = driver(RouterOSFake(data))
    leases = {x.mac: x for x in d.leases()}
    assert leases["02:00:00:00:21:02"].expires is None and "02:00:00:00:21:03" in leases


def test_a_menu_is_matched_in_lower_case_for_redaction() -> None:
    assert _path_fields("snmp/community") == _path_fields("SNMP/Community".lower()) == {"name"}
    assert _resolve("/rest/SNMP/Community")[1] == "snmp/community"
    assert _path_fields("system/script/environment/x") == {"value"}
    assert not _path_fields("system/script")
