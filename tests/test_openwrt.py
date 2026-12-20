"""OpenWrt over rpcd's /ubus JSON-RPC, against a fake rpcd (shapes from rpcd/luci-rpc)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakelan import MiNode
from helpers import FIXTURES, UbusFake, creds
from openwrt_fakes import PagesHost, http_error, luci_login_required
from tp_link_fakes import LuciFake

from router_cli._errors import NetworkError, NotLoggedInError
from router_cli.drivers import detect
from router_cli.drivers.openwrt import LUCI_LOGIN_PATH, OpenWrt
from router_cli.models import PortForward

DATA: dict[str, Any] = json.loads((FIXTURES / "openwrt" / "ubus.json").read_text())


def handlers() -> dict[tuple[str, str], Any]:
    def uci_get(args: dict[str, Any]) -> Any:
        config = args["config"]
        if "section" in args:
            return {"values": DATA["uci"][config][args["section"]]}
        values = DATA["uci"][config]
        if "type" in args:
            values = {k: v for k, v in values.items() if v.get(".type") == args["type"]}
        return {"values": values}

    return {
        ("system", "board"): lambda a: DATA["board"],
        ("system", "info"): lambda a: DATA["info"],
        ("network.interface", "dump"): lambda a: DATA["interfaces"],
        ("luci-rpc", "getHostHints"): lambda a: DATA["hints"],
        ("luci-rpc", "getDHCPLeases"): lambda a: DATA["leases"],
        ("iwinfo", "devices"): lambda a: {"devices": ["phy0-ap0"]},
        ("iwinfo", "info"): lambda a: {"frequency": 5180, "ssid": "TESTNET"},
        ("iwinfo", "assoclist"): lambda a: DATA["assoclist"],
        ("uci", "get"): uci_get,
    }


def driver() -> tuple[OpenWrt, UbusFake]:
    fake = UbusFake(handlers())
    return OpenWrt(fake, creds("root")), fake


def test_detect() -> None:
    assert detect(UbusFake({})) == ("openwrt", "OpenWrt")


MINIMAL_LOGIN = (FIXTURES / "openwrt" / "luci_login_minimal.html").read_text()
STUB = "<html><body>Loading...</body></html>"  # no LuCI marker at all
FORM = (
    '<form method="post"><input type="text" name="luci_username">'
    '<input type="password" name="luci_password"></form>'
)
SPLIT_FORMS = '<form><input name="luci_username"></form><form><input name="luci_password"></form>'
LOGIN = LUCI_LOGIN_PATH


@pytest.mark.parametrize(
    ("pages", "claimed", "asked"),
    [
        # the stock page: LuCI's own URLs on `/`, no second request
        ({"/": '<link href="/luci-static/bootstrap/cascade.css">'}, True, ["/"]),
        ({"/": '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/">'}, True, ["/"]),
        # `/` redirected (the transport followed it) to a minimal theme's login page
        ({"/": MINIMAL_LOGIN}, True, ["/"]),
        # ... or to LuCI's 403 challenge, which is what a real LuCI answers with
        ({"/": luci_login_required()}, True, ["/"]),
        # a landing page with no marker: LuCI's login behind it is a minimal theme / a 403
        ({"/": STUB, LOGIN: MINIMAL_LOGIN}, True, ["/", LOGIN]),
        ({"/": STUB, LOGIN: FORM}, True, ["/", LOGIN]),
        ({"/": STUB, LOGIN: luci_login_required()}, True, ["/", LOGIN]),
        # a landing page that is an HTTP error does not stop the second look
        ({LOGIN: luci_login_required()}, True, ["/", LOGIN]),
        ({LOGIN: MINIMAL_LOGIN}, True, ["/", LOGIN]),
        # (unquoted attributes, what a minifier writes, are still a form)
        ({"/": STUB, LOGIN: FORM.replace('"', "")}, True, ["/", LOGIN]),
        # a title or a comment is not evidence: anyone can write one
        ({"/": "<title>gw - LuCI</title>"}, False, ["/", LOGIN]),
        ({"/": "<!-- the encrypted-LuCI web UI shell -->"}, False, ["/", LOGIN]),
        ({"/": "<title>gw - LuCI</title><p>LuCI</p>", LOGIN: "<h1>LuCI</h1>"}, False, None),
        ({"/": STUB}, False, ["/", LOGIN]),
        # a 403 is LuCI's only with LuCI's own header; the header on another status is not
        ({"/": STUB, LOGIN: http_error(LOGIN, 403)}, False, None),
        (
            {"/": STUB, LOGIN: http_error(LOGIN, 403, (("X-LuCI-Login-Required", "no"),))},
            False,
            None,
        ),
        (
            {"/": STUB, LOGIN: http_error(LOGIN, 401, (("X-LuCI-Login-Required", "yes"),))},
            False,
            None,
        ),
        # one field, the names as text / script / data-name / a comment, or one in each of
        # two forms: not LuCI's login form
        ({"/": STUB, LOGIN: '<form><input name="luci_username"></form>'}, False, None),
        ({"/": STUB, LOGIN: '<form><input name="luci_password"></form>'}, False, None),
        ({"/": STUB, LOGIN: "<p>luci_username luci_password</p>"}, False, None),
        (
            {"/": STUB, LOGIN: "<script>f('luci_username'); g('luci_password');</script>"},
            False,
            None,
        ),
        ({"/": STUB, LOGIN: FORM.replace(' name="', ' data-name="')}, False, None),
        ({"/": STUB, LOGIN: f"<!-- {FORM} -->"}, False, None),
        ({"/": STUB, LOGIN: SPLIT_FORMS}, False, None),
    ],
)
def test_probe_wants_luci_s_own_evidence(
    pages: dict[str, str | Exception], claimed: bool, asked: list[str] | None
) -> None:
    host = PagesHost(pages)
    assert (OpenWrt.probe(host) == "OpenWrt") is claimed
    if asked is not None:
        assert host.asked == asked


def test_a_minimal_theme_login_is_detected_as_openwrt() -> None:
    host = PagesHost({"/": STUB, LOGIN: MINIMAL_LOGIN})
    assert detect(host) == ("openwrt", "OpenWrt")
    assert host.asked.count("/") == host.asked.count(LOGIN) == 1  # one GET per page


def test_a_luci_login_challenge_is_detected_as_openwrt() -> None:
    assert detect(PagesHost({"/": STUB, LOGIN: luci_login_required()})) == ("openwrt", "OpenWrt")


def test_a_second_probe_that_cannot_connect_is_no_claim_but_a_first_one_is_unreachable() -> None:
    down = NetworkError(what="could not reach http://192.0.2.1", why="timed out")
    assert OpenWrt.probe(PagesHost({"/": STUB, LOGIN: down})) is None
    with pytest.raises(NetworkError):
        OpenWrt.probe(PagesHost({"/": down}))


@pytest.mark.parametrize(
    "tp_link_landing",
    [
        (FIXTURES / "tp_link" / "index.html").read_text(),
        (FIXTURES / "tp_link" / "root_redirect.html").read_text(),
    ],
    ids=["encrypted-LuCI shell", "legacy redirect stub"],
)
def test_tp_link_pages_are_not_claimed_even_with_a_second_probe(tp_link_landing: str) -> None:
    # TP-Link serves its own login at the second path too (what a real box does)
    host = PagesHost({"/": tp_link_landing, LOGIN: tp_link_landing})
    assert OpenWrt.probe(host) is None
    assert OpenWrt.probe(LuciFake()) is None


@pytest.mark.parametrize(
    "init_info",
    sorted((FIXTURES / "miwifi" / "mesh").glob("*/xqsystem_init_info.json")),
    ids=lambda p: p.parent.name,
)
def test_a_xiaomi_node_is_not_claimed(init_info: Path) -> None:
    text = init_info.read_text()
    assert OpenWrt.probe(PagesHost({"/": text, LOGIN: text})) is None
    # MiWiFi sends `/cgi-bin/luci/` on to its own `/web` UI: its page names LuCI, not its form
    xiaomi_login = '<html><a href="/cgi-bin/luci/web">Mi router</a> <!-- LuCI --></html>'
    assert OpenWrt.probe(PagesHost({"/": text, LOGIN: xiaomi_login})) is None


def test_a_xiaomi_node_that_answers_every_path_with_its_api_is_not_claimed() -> None:
    assert OpenWrt.probe(MiNode("192.0.2.20", "02:00:00:00:00:20")) is None


def test_status() -> None:
    d, fake = driver()
    status = d.status()
    assert status.router.model == "Test Router AX1800"
    assert status.router.firmware.startswith("OpenWrt 23.05")
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.netmask, status.wan.gateway) == (
        "192.0.2.20",
        "255.255.255.0",
        "192.0.2.1",
    )
    assert status.lan_ip == "10.0.0.1"
    assert fake.calls[0][:2] == ("session", "login")


def test_devices_merge_leases_hints_and_stations() -> None:
    d, _ = driver()
    devices = {x.mac: x for x in d.devices()}
    wired = devices["02:00:00:00:00:21"]
    assert (wired.ip, wired.hostname, wired.interface) == ("10.0.0.21", "nas", "lan")
    wifi = devices["02:00:00:00:00:22"]
    assert (wifi.interface, wifi.band, wifi.rssi_dbm, wifi.hostname) == (
        "wifi",
        "5GHz",
        -48,
        "phone",
    )
    only_wifi = devices["02:00:00:00:00:23"]
    assert only_wifi.ip == "10.0.0.23" and only_wifi.hostname == "tablet"  # from host hints


def test_leases_and_reservations() -> None:
    d, _ = driver()
    reservations = d.reservations()
    assert [(r.mac, r.ip, r.name) for r in reservations] == [
        ("02:00:00:00:00:21", "10.0.0.21", "nas")
    ]
    leases = {x.mac: x for x in d.leases()}
    assert leases["02:00:00:00:00:21"].kind == "reservation"
    assert leases["02:00:00:00:00:22"].kind == "dynamic"


def test_reserve_plan_uses_uci_and_redacts_the_session() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02:00:00:00:00:22", "10.0.0.50", "My Phone")
    add, commit = plan.requests
    assert add.kind == commit.kind == "write"
    _sid, obj, method, args = add.json_body["params"]
    assert (obj, method) == ("uci", "add")
    assert args == {
        "config": "dhcp",
        "type": "host",
        "values": {"mac": "02:00:00:00:00:22", "ip": "10.0.0.50", "name": "My-Phone"},
    }
    assert commit.json_body["params"][1:3] == ["uci", "commit"]
    shown = json.dumps(add.to_dict(fake.base_url))
    assert "<session>" in shown and fake.session not in shown
    assert not [r for r in fake.sent if r.kind == "write"]  # planning never writes
    update = d.plan_reserve("02:00:00:00:00:21", "10.0.0.60", None)
    assert update.requests[0].json_body["params"][2] == "set"
    remove = d.plan_unreserve("02:00:00:00:00:21")
    assert remove.requests[0].json_body["params"][2:] == [
        "delete",
        {"config": "dhcp", "section": "cfg01"},
    ]


def test_port_forwards() -> None:
    d, _ = driver()
    rules = d.port_forwards()
    assert len(rules) == 1 and rules[0].external_start == 8443 and rules[0].local_start == 443
    assert rules[0].protocol == "tcp"
    plan = d.plan_port_forward_add(
        PortForward(-1, "10.0.0.21", 80, 80, None, 8080, 8080, "both", "web")
    )
    values = plan.requests[0].json_body["params"][3]["values"]
    assert (
        values["proto"] == "tcp udp"
        and values["dest_ip"] == "10.0.0.21"
        and values["target"] == "DNAT"
    )


def test_settings_areas_hide_keys() -> None:
    d, _ = driver()
    wifi = d.read_area("wifi")
    assert wifi["default_radio0.key"] == "<hidden>" and wifi["default_radio0.ssid"] == "TESTNET"
    assert d.read_area("wifi", show_secrets=True)["default_radio0.key"] == "fixture-wifi-key"
    assert d.read_area("dhcp")["leasetime"] == "12h"
    plan = d.plan_area("wifi", {"default_radio0.ssid": "NEWNET"})
    assert plan.requests[0].json_body["params"][3] == {
        "config": "wireless",
        "section": "default_radio0",
        "values": {"ssid": "NEWNET"},
    }


def test_login_failures() -> None:
    fake = UbusFake(handlers())
    with pytest.raises(NotLoggedInError):
        OpenWrt(fake, creds("root", "wrong")).devices()
    with pytest.raises(NotLoggedInError):
        OpenWrt(fake, None).devices()


def test_fixture_file_exists() -> None:
    assert Path(FIXTURES / "openwrt" / "ubus.json").is_file()


def test_info_reports_the_lan_bridge_mac_then_the_radios_and_never_the_wan_port() -> None:
    fake = UbusFake(
        {
            **handlers(),
            ("network.interface", "dump"): lambda a: {
                "interface": [
                    {"interface": "wan", "l3_device": "eth1", "ipv4-address": []},
                    {"interface": "lan", "l3_device": "br-lan", "ipv4-address": []},
                ]
            },
            ("network.device", "status"): lambda a: {
                "br-lan": {"macaddr": "02:00:00:00:0a:01"},
                "eth1": {"macaddr": "02:00:00:00:0a:09"},
            }.get(a["name"], {}),
            ("iwinfo", "devices"): lambda a: {"devices": ["phy0-ap0", "phy1-ap0"]},
            ("iwinfo", "info"): lambda a: {
                "phy0-ap0": {"bssid": "02:00:00:00:0A:02"},
                "phy1-ap0": {"bssid": "02:00:00:00:0a:01"},  # the same as the bridge: once
            }[a["device"]],
        }
    )
    info = OpenWrt(fake, creds("root")).info()
    assert info.macs == ["02:00:00:00:0a:01", "02:00:00:00:0a:02"]
    assert not any(a.get("name") == "eth1" for _o, _m, a in fake.calls)  # the WAN port is not asked


def test_info_without_network_device_or_iwinfo_has_no_macs_but_still_works() -> None:
    fake = UbusFake({("system", "board"): lambda a: DATA["board"]})  # every other call: not found
    info = OpenWrt(fake, creds("root")).info()
    assert info.macs == [] and info.model == DATA["board"]["model"]
