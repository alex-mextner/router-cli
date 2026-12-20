"""What a stored credential adds: the device report and the checks over it."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from diag_helpers import DHCP_SERVER, GATEWAY, LOCAL_IP, at, make_facts, night_lines

from router_cli.diagnostics import check_devices, devices, hostnet
from router_cli.diagnostics.facts import Facts
from router_cli.diagnostics.findings import Finding

LABEL = "Huawei HG-TEST at 192.0.2.1"


def report(**overrides: object) -> devices.DeviceReport:
    fields: dict[str, object] = {
        "address": GATEWAY,
        "role": "gateway",
        "label": LABEL,
        "driver": "huawei_hg8xxx",
    }
    return devices.DeviceReport(**(fields | overrides))  # type: ignore[arg-type]


def by_id(findings: list[Finding], id_: str) -> Finding:
    (found,) = [f for f in findings if f.id == id_]
    return found


def ids(findings: list[Finding]) -> list[str]:
    return [f.id for f in findings]


# ── the report model ─────────────────────────────────────────────────────────
def test_a_gateway_report_keeps_what_a_diagnosis_uses() -> None:
    got = devices.gateway_report(
        address=GATEWAY,
        label=LABEL,
        driver="huawei_hg8xxx",
        uptime_s=3600,
        wan_ip=None,
        connections=[
            {"internet": False, "status": "Connected", "ip": "198.51.100.5"},
            {"internet": True, "status": "Disconnected", "ip": "203.0.113.7"},
        ],
        optical={"link": " up ", "rx_dbm": -19.5, "tx_dbm": 2, "temperature_c": "n/a"},
        dhcp={"enabled": False},
        radios={"2.4GHz": {"enabled": True, "channel": 6}, "5GHz": {"enabled": False}},
        unavailable=["wifi-5g: the page differs"],
    )
    assert (got.wan_status, got.wan_ip) == ("Disconnected", "203.0.113.7")  # the internet one
    assert got.optics == devices.Optics("up", -19.5, 2.0, None)  # a non-number is None, not a guess
    assert got.dhcp_enabled is False
    assert got.radios == (devices.Radio("2.4GHz", True, 6), devices.Radio("5GHz", False, None))
    assert got.unavailable == ("wifi-5g: the page differs",)


def test_a_gateway_that_says_nothing_has_nothing_in_the_report() -> None:
    got = devices.gateway_report(
        address=GATEWAY, label=LABEL, driver="x", uptime_s=None, wan_ip="203.0.113.9"
    )
    assert (got.wan_status, got.wan_ip, got.optics, got.dhcp_enabled, got.radios) == (
        None,
        "203.0.113.9",
        None,
        None,
        (),
    )


@dataclass
class Node:
    ip: str | None = "192.0.2.20"
    reachable: bool = True
    mode: str = "ap"
    uptime_s: int | None = 7200
    model: str | None = "RD28"
    name: str | None = "second"


def test_a_mesh_node_report_needs_an_answer_and_something_to_say() -> None:
    got = devices.mesh_node_report(Node())
    assert got is not None
    assert (got.mode, got.uptime_s, got.role) == ("access point", 7200, "mesh-node")
    assert got.label == "Xiaomi RD28 'second' at 192.0.2.20"
    assert devices.mesh_node_report(Node(reachable=False)) is None
    assert devices.mesh_node_report(Node(ip=None)) is None
    assert devices.mesh_node_report(Node(mode="unknown", uptime_s=None)) is None
    only_uptime = devices.mesh_node_report(Node(mode="unknown"))
    assert only_uptime is not None and only_uptime.mode is None


# ── a restart that explains a link drop ──────────────────────────────────────
def night_facts(**overrides: object) -> Facts:
    return make_facts(
        *night_lines(date(2026, 12, 17)), now=at(17, 14, 0), days=1, **overrides
    )  # Down 03:00:09 ... Up 03:01:08


def test_a_device_that_booted_inside_the_link_drop_is_the_cause_of_it() -> None:
    uptime = int((at(17, 14, 0) - at(17, 3, 0, 45)).total_seconds())  # booted 03:00:45
    found = check_devices.check_devices(night_facts(), [report(uptime_s=uptime)])
    reboot = by_id(found, "device.reboot-matches-link-drop")
    assert reboot.confidence == "CONFIRMED" and reboot.owner_must_act
    assert "restarted at 03:00:45" in reboot.title
    assert any("booted at 2026-12-17 03:00:45" in e.text for e in reboot.evidence)
    assert any("Link is Down" in e.text or "Down 03:00:09" in e.text for e in reboot.evidence)
    assert "device.recent-reboot" not in ids(found)


def test_a_restart_unrelated_to_any_drop_is_news_but_not_a_cause() -> None:
    uptime = 5 * 3600  # booted 09:00, nowhere near 03:00
    found = check_devices.check_devices(night_facts(), [report(uptime_s=uptime)])
    assert ids(found).count("device.recent-reboot") == 1
    assert "device.reboot-matches-link-drop" not in ids(found)
    assert by_id(found, "device.recent-reboot").severity == "info"


def test_a_device_up_for_days_has_nothing_to_say_about_a_drop() -> None:
    found = check_devices.check_devices(night_facts(), [report(uptime_s=9 * 86400)])
    assert ids(found) == ["device.readout"]


def test_a_boot_just_outside_the_drop_still_matches_within_the_grace_not_beyond() -> None:
    inside = int((at(17, 14, 0) - at(17, 3, 4, 0)).total_seconds())  # four minutes after the Up
    outside = int((at(17, 14, 0) - at(17, 3, 7, 0)).total_seconds())  # six minutes after it
    assert "device.reboot-matches-link-drop" in ids(
        check_devices.check_devices(night_facts(), [report(uptime_s=inside)])
    )
    assert "device.reboot-matches-link-drop" not in ids(
        check_devices.check_devices(night_facts(), [report(uptime_s=outside)])
    )


# ── the gateway's own state ──────────────────────────────────────────────────
def test_a_wan_connection_that_is_not_up_is_critical() -> None:
    found = check_devices.check_devices(
        make_facts(), [report(wan_status="Disconnected", wan_ip="203.0.113.7")]
    )
    wan = by_id(found, "wan.down")
    assert wan.severity == "critical" and wan.confidence == "CONFIRMED"
    assert "Disconnected" in wan.title
    assert "wan.down" not in ids(
        check_devices.check_devices(make_facts(), [report(wan_status="Connected")])
    )
    assert "wan.down" not in ids(
        check_devices.check_devices(make_facts(), [report(wan_status=None)])
    )


def test_the_optical_link_and_light_level_are_judged() -> None:
    def judge(**optics: object) -> list[str]:
        return ids(
            check_devices.check_devices(make_facts(), [report(optics=devices.Optics(**optics))])
        )  # type: ignore[arg-type]

    assert "optics.link-down" in judge(link="Down")
    assert "optics.link-down" in judge(link="LOS")
    assert "optics.weak-signal" in judge(link="up", rx_dbm=-28.2)
    assert "optics.overload" in judge(link="up", rx_dbm=-6.0)
    assert judge(link="up", rx_dbm=-19.4, tx_dbm=2.1) == ["device.readout"]


def test_two_dhcp_servers_are_two_when_the_gateways_own_is_on() -> None:
    lease = hostnet.CurrentLease(
        LOCAL_IP, "255.255.255.0", DHCP_SERVER, 3600, (GATEWAY,), (GATEWAY,), None
    )
    facts = make_facts(lease=lease)
    on = by_id(
        check_devices.check_devices(facts, [report(dhcp_enabled=True)]), "dhcp.gateway-also-serves"
    )
    assert on.severity == "warning" and DHCP_SERVER in on.title
    assert "dhcp.gateway-also-serves" not in ids(
        check_devices.check_devices(facts, [report(dhcp_enabled=False)])
    )
    own = hostnet.CurrentLease(
        LOCAL_IP, "255.255.255.0", GATEWAY, 3600, (GATEWAY,), (GATEWAY,), None
    )
    assert "dhcp.gateway-also-serves" not in ids(
        check_devices.check_devices(make_facts(lease=own), [report(dhcp_enabled=True)])
    )
    node = report(role="mesh-node", address="192.0.2.20", dhcp_enabled=True)
    assert "dhcp.gateway-also-serves" not in ids(check_devices.check_devices(facts, [node]))


def test_the_readout_lists_every_device_with_what_it_said() -> None:
    gateway = report(
        uptime_s=39_555,
        wan_status="Connected",
        wan_ip="203.0.113.7",
        optics=devices.Optics("up", -19.4, 2.1, 41.0),
        dhcp_enabled=False,
        radios=(devices.Radio("2.4GHz", True, 6), devices.Radio("5GHz", False)),
        unavailable=("wifi-5g: layout differs",),
    )
    node = report(
        role="mesh-node",
        address="192.0.2.20",
        label="Xiaomi RD28 at 192.0.2.20",
        mode="router",
        uptime_s=90_000,
    )
    readout = by_id(check_devices.check_devices(make_facts(), [gateway, node]), "device.readout")
    assert readout.severity == "info" and len(readout.evidence) == 2
    first, second = (e.text for e in readout.evidence)
    assert first == (
        f"{LABEL}: uptime 10 h 59 min, WAN Connected (203.0.113.7), optics up, rx -19.4 dBm, "
        "tx 2.1 dBm, 41 °C, LAN DHCP server off, radios 2.4GHz on ch 6, 5GHz off, "
        "not readable: wifi-5g: layout differs"
    )
    assert second == "Xiaomi RD28 at 192.0.2.20: uptime 1 d 1 h, mode router"


def test_no_devices_no_findings() -> None:
    assert check_devices.check_devices(make_facts(), []) == []
