"""`status` tells the uptime the same way on every driver — seconds in ``uptime_s``, one text
format in ``uptime_text``, None (never 0) when the router does not say — and `router status`
shows what a fibre gateway adds: its connections, its optical link, what it would not give."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from helpers import FIXTURES, UbeeFake, UbusFake, creds, ubee_page
from huawei_fakes import HuaweiFake, fixture

from router_cli import cli
from router_cli.commands import _common
from router_cli.drivers.base import BaseDriver
from router_cli.drivers.huawei_hg8xxx import HuaweiHG8xxx
from router_cli.drivers.miwifi import MiWiFi
from router_cli.drivers.openwrt import OpenWrt
from router_cli.drivers.ubee_evw32c import UbeeEVW32C
from router_cli.http import HttpRequest, check_path
from router_cli.models import to_json

OPENWRT: dict[str, Any] = json.loads((FIXTURES / "openwrt" / "ubus.json").read_text())
MIWIFI_STATUS: dict[str, Any] = json.loads(
    (FIXTURES / "miwifi" / "root" / "misystem_status.json").read_text()
)
UPTIME_TEXT = re.compile(r"\d+ days \d\dh:\d\dm:\d\ds")


def openwrt(info: dict[str, Any]) -> OpenWrt:
    return OpenWrt(
        UbusFake(
            {
                ("system", "board"): lambda a: OPENWRT["board"],
                ("system", "info"): lambda a: info,
                ("network.interface", "dump"): lambda a: OPENWRT["interfaces"],
            }
        ),
        creds("root"),
    )


class XiaomiFake:
    """A mesh node: the public init_info, and misystem/status behind a login."""

    base_url = "http://192.0.2.20"

    def __init__(self, status: dict[str, Any]) -> None:
        self.status = status

    def get(self, path: str) -> str:
        check_path(path)
        if path.endswith("init_info"):
            info = {"model": "xiaomi.router.synth", "displayName": "Synthetic Mesh"}
            return json.dumps({**info, "newEncryptMode": 1, "romversion": "1.0.180"})
        if path.endswith("/api/misystem/status"):
            return json.dumps(self.status)
        return json.dumps({"code": 404})

    def send(self, request: HttpRequest) -> str:
        if request.kind == "logout":
            return "{}"
        assert request.kind == "login"
        return json.dumps({"code": 0, "token": "0123abcd"})


def ubee(page_uptime: str = "94 days 01h:25m:22s") -> UbeeEVW32C:
    fake = UbeeFake()
    page = ubee_page("UbeeSysInfo.asp")
    assert "94 days 01h:25m:22s" in page
    fake.overrides["UbeeSysInfo.asp"] = page.replace("94 days 01h:25m:22s", page_uptime)
    return UbeeEVW32C(fake, creds())


def huawei(page_has_uptime: bool = True) -> HuaweiHG8xxx:
    fake = HuaweiFake()
    if not page_has_uptime:
        fake.overrides["/html/ssmp/deviceinfo/deviceinfo.asp"] = fixture("deviceinfo.asp").replace(
            "var dev_uptime", "var other"
        )
    return HuaweiHG8xxx(fake, creds("root", "secret"))


def xiaomi(up_time: Any = MIWIFI_STATUS["upTime"]) -> MiWiFi:
    status = {k: v for k, v in MIWIFI_STATUS.items() if k != "upTime"}
    if up_time is not None:
        status["upTime"] = up_time
    return MiWiFi(XiaomiFake(status), creds())


Factory = Callable[[], BaseDriver]
SAYS_UPTIME: list[Any] = [
    pytest.param(ubee, 94 * 86400 + 5122, "94 days 01h:25m:22s", id="ubee"),
    pytest.param(lambda: openwrt(OPENWRT["info"]), 93784, "1 days 02h:03m:04s", id="openwrt"),
    pytest.param(huawei, 93784, "1 days 02h:03m:04s", id="huawei"),
    pytest.param(xiaomi, 8220952, "95 days 03h:35m:52s", id="miwifi"),
]
SAYS_NOTHING: list[Any] = [
    # the Ubee passes on the words its page used; the others have nothing to write
    pytest.param(lambda: ubee("not a duration"), "not a duration", id="ubee"),
    pytest.param(
        lambda: ubee("1000000000 days 00h:00m:00s"),
        "1000000000 days 00h:00m:00s",
        id="ubee-overflow",
    ),
    pytest.param(lambda: openwrt({"load": [0, 0, 0]}), None, id="openwrt"),
    pytest.param(lambda: huawei(page_has_uptime=False), None, id="huawei"),
    pytest.param(lambda: xiaomi(None), None, id="miwifi"),
    # a counter below zero is no uptime either
    pytest.param(lambda: openwrt({"uptime": -1}), None, id="openwrt-negative"),
    pytest.param(lambda: openwrt({"uptime": float("inf")}), None, id="openwrt-infinite"),
    pytest.param(lambda: openwrt({"uptime": 10**18}), None, id="openwrt-overflow"),
    pytest.param(lambda: xiaomi("-5.00"), None, id="miwifi-negative"),
]


@pytest.mark.parametrize(("make", "seconds", "text"), SAYS_UPTIME)
def test_every_driver_reports_uptime_the_same_way(make: Factory, seconds: int, text: str) -> None:
    driver = make()
    status = driver.status()
    assert (status.uptime_s, status.uptime_text) == (seconds, text)
    assert UPTIME_TEXT.fullmatch(text)
    assert driver.uptime_s() == seconds  # the cheap read agrees with the full status
    assert to_json(status)["uptime_s"] == seconds


@pytest.mark.parametrize(("make", "text"), SAYS_NOTHING)
def test_a_router_that_does_not_say_has_no_uptime_not_a_zero(
    make: Factory, text: str | None
) -> None:
    driver = make()
    status = driver.status()
    assert (status.uptime_s, status.uptime_text) == (None, text)
    assert driver.uptime_s() is None


# ── `router status` on a Huawei ──────────────────────────────────────────────
@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> HuaweiFake:
    fake = HuaweiFake()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))

    def open_driver(args: Any) -> BaseDriver:
        return _common.track(HuaweiHG8xxx(fake, creds("root", "secret")), args)

    monkeypatch.setattr(_common, "open_driver", open_driver)
    return fake


def test_status_shows_the_fibre_link_and_the_connections(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(re.fullmatch(r"uptime     1 days 02h:03m:04s  \(since .+\)", ln) for ln in lines)
    assert "connection 1_INTERNET_R_VID_100: Connected  192.0.2.10" in lines
    assert "connection 2_OTHER_B_VID_200: Disconnected" in lines
    assert "optical    link ok, rx -21.48 dBm, tx 2.31 dBm, 47 °C" in lines
    assert not any(ln.startswith("missing") for ln in lines)


def test_status_json_carries_the_same_facts(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["uptime_s"], data["uptime_text"]) == (93784, "1 days 02h:03m:04s")
    assert data["extra"]["optical"] == {
        "link": "ok",
        "rx_dbm": -21.48,
        "tx_dbm": 2.31,
        "temperature_c": 47.0,
    }
    states = {c["name"]: c["status"] for c in data["extra"]["wan_connections"]}
    assert states == {"1_INTERNET_R_VID_100": "Connected", "2_OTHER_B_VID_200": "Disconnected"}
    assert data["wan"]["ipv4"] == "192.0.2.10"


def test_wan_unreadable_rows_are_distinct_from_an_empty_wan_list() -> None:
    fake = HuaweiFake()
    path = "/html/bbsp/common/getwanlist.asp"
    fake.overrides[path] = "var WanList = new Array();"
    driver = HuaweiHG8xxx(fake, creds("root", "secret"))
    assert driver.status().extra["wan_connections"] == []
    fake.overrides[path] = 'var WanList = new Array(new WanIP("fictional-domain", unparsed));'
    status = driver.status()
    assert "wan_connections" not in status.extra
    assert any("wan:" in note and "unreadable" in note for note in status.extra["unavailable"])


def test_a_section_the_gateway_would_not_give_is_named_not_hidden(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides["/html/amp/opticinfo/opticinfo.asp"] = "<html>nothing here</html>"
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "optical    " not in out
    missing = [ln for ln in out.splitlines() if ln.startswith("missing    optical: ")]
    assert missing and "unexpected layout" in missing[0]
    assert "uptime     1 days" in out  # the rest of the status is still there
