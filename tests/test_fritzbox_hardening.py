"""FRITZ!Box driver: what counts as a TR-064 device, and units that are not routers."""

from __future__ import annotations

import io

import pytest
from fakelan import FakeLan
from fritz_fakes import FritzFake, fixture_text
from helpers import creds

from router_cli import cli, credentials
from router_cli._errors import NetworkError, RouterError, UnsupportedError
from router_cli.drivers import detect
from router_cli.drivers.fritzbox import FritzBox, parse_description

LAN = "02:00:00:00:00:01"
UPNP_IGD = (
    '<root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
    "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
    "<modelName>Some UPnP router</modelName></device></root>"
)


def repeater() -> FritzFake:
    return FritzFake(
        description=fixture_text("tr64desc_repeater.xml"),
        boxinfo_text=fixture_text("jason_boxinfo_repeater.xml"),
    )


def repeater_box() -> FritzBox:
    return FritzBox(repeater(), creds("tester", "secret"))


# ── only a TR-064 device description is TR-064 ───────────────────────────────────────────────
@pytest.mark.parametrize(
    "body",
    [
        '<html xmlns="http://www.w3.org/1999/xhtml"><body>Welcome</body></html>',
        "<root/>",
        UPNP_IGD,
        "<root><device><modelName>FRITZ!Box 7590</modelName></device></root>",
        "<root><device><deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType><deviceList>"
        "<device><deviceType>urn:dslforum-org:device:LANDevice:1</deviceType></device>"
        "</deviceList></device></root>",
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"/>',
    ],
)
def test_a_well_formed_document_that_is_not_a_tr064_description_is_refused(body: str) -> None:
    with pytest.raises(RouterError) as err:
        FritzBox(FritzFake(description=body)).preflight()
    assert "TR-064 device description" in err.value.what


def test_login_does_not_ask_for_a_password_when_the_description_is_not_tr064(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fakelan.add("192.168.0.1", LAN, FritzFake(description=UPNP_IGD))

    def no_prompt(prompt: str = "") -> str:
        raise AssertionError("a password was asked for a host that is not a TR-064 device")

    monkeypatch.setattr("getpass.getpass", no_prompt)
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    assert cli.main(["login", "--host", "192.168.0.1", "--user", "tester"]) != 0
    assert "TR-064 device description" in capsys.readouterr().err
    assert credentials.entry(LAN) is None


def test_a_real_description_still_passes_preflight() -> None:
    assert "FRITZ!Box 7590" in (FritzBox(FritzFake()).preflight() or "")


# ── a repeater answers boxinfo too: it is named, and the router-only reads step aside ────────
def test_a_repeater_is_detected_under_its_own_model_name() -> None:
    name, model = detect(repeater())
    assert name == "fritzbox" and model == "FRITZ!Repeater 6000"


def test_preflight_names_the_unit_kind() -> None:
    note = FritzBox(repeater()).preflight() or ""
    assert "FRITZ!Repeater 6000" in note and "a repeater unit, no WAN" in note


def test_status_of_a_repeater_has_no_wan_and_asks_for_no_routing() -> None:
    fake = repeater()
    status = FritzBox(fake, creds("tester", "secret")).status()
    assert status.router.model == "FRITZ!Repeater 6000"
    assert status.uptime_s == 93784
    assert status.wan is None and status.lan_ip is None
    assert "wan_connections" not in status.extra and status.extra["device_kind"] == "repeater"
    asked = {service for service, _action, _args in fake.calls}
    assert asked <= {"DeviceInfo:1", "WLANConfiguration:1", "WLANConfiguration:2"}


def test_a_box_that_lists_no_wan_service_is_not_asked_for_one() -> None:
    description = fixture_text("tr64desc.xml").replace("WANIPConnection:1", "Ignored:1")
    fake = FritzFake(description=description)
    status = FritzBox(fake, creds("tester", "secret")).status()
    assert status.wan is None
    assert all(service != "WANIPConnection:1" for service, _a, _g in fake.calls)


def test_devices_of_a_repeater_are_still_listed() -> None:
    assert repeater_box().devices()


LAN_SERVICE = (
    "<service><serviceType>urn:dslforum-org:service:LANHostConfigManagement:1</serviceType>"
    "<controlURL>/upnp/control/lanhostconfigmgm</controlURL></service>"
)


def repeater_listing_the_router_service() -> FritzFake:
    description = fixture_text("tr64desc_repeater.xml").replace(
        "</serviceList>", LAN_SERVICE + "</serviceList>", 1
    )
    return FritzFake(
        description=description, boxinfo_text=fixture_text("jason_boxinfo_repeater.xml")
    )


@pytest.mark.parametrize("area", ["lan", "dhcp"])
def test_router_areas_of_a_repeater_are_unsupported_not_a_guessed_request(area: str) -> None:
    fake = repeater()
    with pytest.raises(UnsupportedError):
        FritzBox(fake, creds("tester", "secret")).read_area(area)
    assert fake.calls == []


@pytest.mark.parametrize("area", ["lan", "dhcp"])
def test_a_repeater_that_lists_the_router_service_is_still_not_read_as_a_router(
    area: str,
) -> None:
    fake = repeater_listing_the_router_service()
    with pytest.raises(UnsupportedError):
        FritzBox(fake, creds("tester", "secret")).read_area(area)
    assert fake.calls == []


def test_status_and_leases_of_a_repeater_that_lists_the_router_service_stay_unrouted() -> None:
    fake = repeater_listing_the_router_service()
    box = FritzBox(fake, creds("tester", "secret"))
    assert box.status().lan_ip is None
    with pytest.raises(UnsupportedError):
        box.leases()
    assert all(service != "LANHostConfigManagement:1" for service, _a, _g in fake.calls)


def test_a_router_that_does_not_list_the_dhcp_service_still_lists_its_hosts() -> None:
    description = fixture_text("tr64desc.xml").replace("LANHostConfigManagement:1", "Unlisted:1")
    assert FritzBox(FritzFake(description=description), creds("tester", "secret")).leases()


def test_the_role_check_does_not_need_the_web_port() -> None:
    box = FritzBox(FritzFake(web_port_down=True), creds("tester", "secret"))
    assert box.leases()  # the TR-064 port alone answers: the model comes from the description


def test_a_repeater_is_not_a_dhcp_server_so_it_has_no_leases() -> None:
    fake = repeater()
    with pytest.raises(UnsupportedError):
        FritzBox(fake, creds("tester", "secret")).leases()
    assert fake.calls == []


# ── what preflight promises the login can do ─────────────────────────────────────────────────
def test_a_description_without_deviceinfo_is_refused_before_the_password_prompt() -> None:
    description = fixture_text("tr64desc.xml").replace("DeviceInfo:1", "Unlisted:1")
    with pytest.raises(RouterError) as err:
        FritzBox(FritzFake(description=description)).preflight()
    assert "DeviceInfo" in err.value.what + err.value.why


def test_a_service_given_by_an_absolute_control_url_is_still_listed() -> None:
    text = fixture_text("tr64desc.xml").replace(
        "<controlURL>/upnp/control/deviceinfo</controlURL>",
        "<controlURL>http://192.168.0.1:49000/upnp/control/deviceinfo</controlURL>",
    )
    assert parse_description(text).services["DeviceInfo:1"] == "/upnp/control/deviceinfo"


def test_status_needs_only_the_tr064_port_to_name_the_box() -> None:
    fake = FritzFake(web_port_down=True)
    status = FritzBox(fake, creds("tester", "secret")).status()
    assert status.router.model == "FRITZ!Box 7590" and status.uptime_s == 93784


@pytest.mark.parametrize(
    ("control", "path"),
    [
        ("http://[x/upnp/control/deviceinfo", None),
        ("upnp/control/deviceinfo", "/upnp/control/deviceinfo"),
        ("http://192.168.0.1:49000/upnp/control/deviceinfo?x=1", "/upnp/control/deviceinfo?x=1"),
        ("", None),
    ],
)
def test_control_urls_are_normalised_and_a_malformed_one_is_only_skipped(
    control: str, path: str | None
) -> None:
    text = fixture_text("tr64desc.xml").replace("/upnp/control/deviceinfo", control, 1)
    services = parse_description(text).services  # never a traceback
    assert services.get("DeviceInfo:1") == path
    assert "Hosts:1" in services


def test_a_host_that_is_down_is_not_blamed_on_tr064_being_off() -> None:
    fake = FritzFake(tr064=False, web_port_down=True)
    with pytest.raises(NetworkError) as err:
        FritzBox(fake).info()
    assert "Allow access for applications" not in err.value.how


def test_the_role_comes_from_the_description_without_touching_the_web_port() -> None:
    fake = FritzFake()
    FritzBox(fake, creds("tester", "secret")).leases()
    assert "/jason_boxinfo.xml" not in fake.gets
