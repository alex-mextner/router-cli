"""Exercise Huawei write plans against synthetic settings pages."""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest
from helpers import creds
from huawei_fakes import HuaweiFake

from router_cli import cli
from router_cli.commands import _common
from router_cli.drivers import huawei_hg8xxx as H
from router_cli.http import HttpRequest

UPNP = "/html/bbsp/upnp/upnp.asp"
PLACEHOLDER = "YOUR_KEY_HERE"
HOSTS = ("192.0.2.12", "192.0.2.13")
WAN = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection"
FORWARD = f"{WAN}.1.PortMapping"
PATHS = {
    "upnp": "/html/bbsp/upnp/set.cgi?x=InternetGatewayDevice.X_HW_MainUPnP&"
    "y=InternetGatewayDevice.X_HW_SlvUPnP&RequestFile=html/bbsp/upnp/upnp.asp",
    "forward": "/html/bbsp/portmapping/del.cgi?"
    "RequestFile=html/bbsp/portmapping/portmappingnew.asp",
    "dmz": "/html/bbsp/dmz/del.cgi?RequestFile=html/bbsp/dmz/dmz.asp",
}


def _page(body: str) -> str:
    return f'<input type="hidden" name="onttoken" value="{PLACEHOLDER}"><script>{body}</script>'


def _upnp(main: int, secondary: int) -> str:
    return (
        _page(f"""
      var enblMainUpnp = '{main}'; var enblSlvUpnp = '{secondary}';
      var CfgModeWord = 'EXAMPLE';
      var spec = new Array(new stSpecParaArray("x.Enable", getCheckVal('Enable'), 1),
                           new stSpecParaArray("y.Enable", getCheckVal('Enable'), 1));
      var url = 'set.cgi?x=InternetGatewayDevice.X_HW_MainUPnP'
              + '&y=InternetGatewayDevice.X_HW_SlvUPnP' + '&RequestFile=html/bbsp/upnp/upnp.asp';
      HWSetAction(null, url, Parameter, tokenvalue);
    """)
        + '<li id="Enable" RealType="CheckBox" BindField="x.Enable" />'
        + '<button id="buttonApply" type="button" onclick="ApplyConfig();">Apply</button>'
    )


def _rules(kind: str, hosts: tuple[str, ...], *, external_ips: tuple[str, ...] = ()) -> str:
    guards = "var isMapFlag = '0'; var isSupportHybrid = '0';"
    helper = '<script src="../../../resource/common/InitForm.asp"></script>'
    if kind == "dmz":
        rows = "".join(
            f'new stDMZInfo("{WAN}.{i}.X_HW_DMZ", "1", "{host}", "0"), '
            for i, host in enumerate(hosts, 1)
        )
        return helper + _page(
            guards
            + f"""
              var IpDmzInfo = new Array({rows}null); var PppDmzInfo = new Array(null);
              SubmitForm.setAction('del.cgi?RequestFile=' + url);
              RemoveInst('html/bbsp/dmz/dmz.asp', 'dmzInstrml');
              HWShowTableListByType(1, "dmzInst", true, 4, TableDataInfo, Columns, Language, null);
        """
        )
    addresses = external_ips or ("",) * len(hosts)
    rows = "".join(
        f'new stPortMap("{FORWARD}.{i}", "1", "", "", "", "{host}", "Example", "{external}"), '
        for i, (host, external) in enumerate(zip(hosts, addresses, strict=True), 1)
    )
    ports = "".join(
        f'new stPortMappingPortList("{FORWARD}.{i}.X_HW_Portlist.1", '
        '"TCP", "443", "9443", "", "0"), '
        for i in range(1, len(hosts) + 1)
    )
    return helper + _page(
        guards
        + f"""
          var WanIPPortMapping = new Array({rows}null); var WanPPPPortMapping = new Array(null);
          var WanIPPortMappingPortList = new Array({ports}null);
          var WanPPPPortMappingPortList = new Array(null);
          SubmitForm.setAction('del.cgi?RequestFile=' + url);
          RemoveInst('html/bbsp/portmapping/portmappingnew.asp', 'portMappingInstrml');
          HWShowTableListByType(1, "portMappingInst", true, 6,
                                TableDataInfo, Columns, Language, null);
    """
    )


class Gateway(HuaweiFake):
    def __init__(self) -> None:
        super().__init__()
        self.make_wrong_change = False
        self.replace_during_delete = False
        self.hidden_upnp_assignment = False
        self.overrides.update(
            {
                UPNP: _upnp(1, 1),
                H.DMZ_PAGE: _rules("dmz", HOSTS),
                H.PORT_MAPPING: "var PORTMAPPING_ENHANCED='1'; var tedataGuide='0';",
                H.PORT_MAPPING_ENHANCED: _rules("forward", HOSTS),
            }
        )

    def send(self, request: HttpRequest) -> str:
        if request.kind != "write":
            return super().send(request)
        self.sent.append(request)
        fields = dict(request.fields)
        assert fields.pop("x.X_HW_Token") == PLACEHOLDER
        if request.path == PATHS["upnp"]:
            assert set(fields) == {"x.Enable", "y.Enable"}
            main, secondary = int(fields["x.Enable"]), int(fields["y.Enable"])
            page = _upnp(main, 1 if self.make_wrong_change else secondary)
            if self.hidden_upnp_assignment:
                page += "<div hidden><script>enblMainUpnp = '1'; enblSlvUpnp = '1';</script></div>"
            self.overrides[UPNP] = page
            return ""
        kind = "dmz" if request.path == PATHS["dmz"] else "forward"
        assert request.path == PATHS[kind]
        expected = f"{WAN}.2.X_HW_DMZ" if kind == "dmz" else f"{FORWARD}.2"
        assert fields == {expected: ""}
        path = H.DMZ_PAGE if kind == "dmz" else H.PORT_MAPPING_ENHANCED
        remaining = HOSTS[1:] if self.make_wrong_change else HOSTS[:1]
        if self.replace_during_delete:
            # Another session replaces the selected slot and adds another rule
            # just before the request arrives. Only the extra survivor is observable.
            changed = (HOSTS[0], "192.0.2.40", "192.0.2.41")
            remaining = (changed[0], changed[2])
        self.overrides[path] = _rules(kind, remaining)
        return ""


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Gateway:
    fake = Gateway()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))

    def open_driver(args: Namespace) -> H.HuaweiHG8xxx:
        driver = H.HuaweiHG8xxx(fake, creds(fake.user, fake.password))
        return _common.track(driver, args)

    monkeypatch.setattr(_common, "open_driver", open_driver)
    return fake


@pytest.mark.parametrize(
    ("kind", "args", "fields"),
    [
        ("upnp", ["options", "set", "upnp=off"], {"x.Enable": "0", "y.Enable": "0"}),
        ("forward", ["port-forward", "rm", "1"], {f"{FORWARD}.2": ""}),
        ("dmz", ["dmz", "set", "remove=1"], {f"{WAN}.2.X_HW_DMZ": ""}),
    ],
)
def test_dry_run_shows_exact_browser_request_without_sending_it(
    gateway: Gateway,
    capsys: pytest.CaptureFixture[str],
    kind: str,
    args: list[str],
    fields: dict[str, str],
) -> None:
    assert cli.main([*args, "--dry-run", "--json"]) == 0
    stdout = capsys.readouterr().out
    data = json.loads(stdout)
    assert PLACEHOLDER not in stdout and data["executed"] is False
    [request] = data["requests"]
    assert request["url"].endswith(PATHS[kind])
    assert request["method"] == "POST"
    assert dict(request["fields"]) == {**fields, "x.X_HW_Token": "<redacted>"}
    assert ("expect_rule" in data) == (kind != "upnp")
    assert not any(request.kind == "write" for request in gateway.sent)


@pytest.mark.parametrize(
    "args",
    [
        ["options", "set", "upnp=off"],
        ["port-forward", "rm", "1"],
        ["dmz", "set", "remove=1"],
    ],
)
@pytest.mark.parametrize("wrong", [False, True])
def test_read_back_checks_both_flags_or_rule_content_after_renumbering(
    gateway: Gateway, capsys: pytest.CaptureFixture[str], args: list[str], wrong: bool
) -> None:
    gateway.make_wrong_change = wrong
    assert cli.main([*args, "--dry-run", "--json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    confirmed = ["--expect-rule", preview["expect_rule"]] if "expect_rule" in preview else []
    assert cli.main([*args, "--yes", "--json", *confirmed]) == (10 if wrong else 0)
    result = capsys.readouterr()
    assert sum(r.kind == "write" for r in gateway.sent) == 1
    assert gateway.logins == gateway.logouts == 2
    if wrong:
        assert "read-back" in result.err
    else:
        assert json.loads(result.out)["executed"] is True


@pytest.mark.parametrize(
    "args",
    [
        ["settings", "set", "management", "lan_telnet=off"],
        ["settings", "set", "management", "lan_ssh=off"],
        ["settings", "set", "management", "wan_management=off"],
        ["wps", "disable"],
        ["firewall", "set", "level=high"],
        ["settings", "set", "attack-protection", "syn_flood=on"],
    ],
)
def test_hidden_account_controls_explain_restriction_without_login_or_write(
    gateway: Gateway, capsys: pytest.CaptureFixture[str], args: list[str]
) -> None:
    assert cli.main([*args, "--dry-run"]) == 6
    assert "not offered to this account" in capsys.readouterr().err
    assert gateway.logins == 0 and not gateway.sent


@pytest.mark.parametrize(
    "args",
    [
        ["options", "set", "upnp=on"],
        ["port-forward", "rm", "1"],
        ["dmz", "set", "remove=1"],
    ],
)
def test_huawei_write_requires_confirmation(
    gateway: Gateway, capsys: pytest.CaptureFixture[str], args: list[str]
) -> None:
    assert cli.main(args) == 3
    assert "--yes" in capsys.readouterr().err
    assert not any(request.kind == "write" for request in gateway.sent)


@pytest.mark.parametrize(
    ("args", "exit_code", "message"),
    [
        (["port-forward", "clear"], 6, "not offered to this account"),
        (["dmz", "set", "host=off"], 2, "needs one rule number"),
    ],
)
def test_bulk_removal_does_not_build_a_plan(
    gateway: Gateway,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    exit_code: int,
    message: str,
) -> None:
    assert cli.main([*args, "--dry-run"]) == exit_code
    assert message in capsys.readouterr().err
    assert gateway.logins == 0 and not gateway.sent


def test_enabling_upnp_from_off_checks_both_instances(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides[UPNP] = _upnp(0, 0)
    assert cli.main(["options", "set", "upnp=on", "--yes", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {
        "upnp": True,
        "main": True,
        "secondary": True,
    }


def test_read_back_detects_an_extra_rule_after_a_concurrent_replacement(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["port-forward", "rm", "1"]
    assert cli.main([*args, "--dry-run", "--json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert "cannot make this delete conditional" in preview["notes"][0]
    gateway.replace_during_delete = True
    assert cli.main([*args, "--yes", "--expect-rule", preview["expect_rule"]]) == 10
    assert "read-back" in capsys.readouterr().err
    assert sum(r.kind == "write" for r in gateway.sent) == 1


def test_confirmation_cannot_delete_whichever_rule_now_occupies_the_same_number(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["port-forward", "rm", "1"]
    assert cli.main([*args, "--dry-run", "--json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    gateway.overrides[H.PORT_MAPPING_ENHANCED] = _rules("forward", ("192.0.2.40", "192.0.2.41"))
    assert cli.main([*args, "--yes", "--expect-rule", preview["expect_rule"]]) == 3
    assert "preview again" in capsys.readouterr().err
    assert not any(request.kind == "write" for request in gateway.sent)


def test_preview_displays_the_current_destination_after_list_order_changes(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["port-forward", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[1]["local_ip"] == HOSTS[1]
    gateway.overrides[H.PORT_MAPPING_ENHANCED] = _rules("forward", (HOSTS[1], HOSTS[0]))
    assert cli.main(["port-forward", "rm", "1", "--dry-run", "--json"]) == 0
    target = json.loads(capsys.readouterr().out)["target"]
    assert target["destination"] == HOSTS[0]
    assert target["ports"][0]["protocol"] == "tcp"
    assert target["ports"][0]["external"] == "9443"


def test_preview_distinguishes_external_ip_when_the_other_fields_match(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    hosts = (HOSTS[0], HOSTS[0])
    ip_a, ip_b = "198.51.100.22", "198.51.100.23"
    gateway.overrides[H.PORT_MAPPING_ENHANCED] = _rules("forward", hosts, external_ips=(ip_a, ip_b))
    assert cli.main(["port-forward", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[1]["external_ip"] == ip_b
    gateway.overrides[H.PORT_MAPPING_ENHANCED] = _rules("forward", hosts, external_ips=(ip_b, ip_a))
    assert cli.main(["port-forward", "rm", "1", "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["target"]["external_ip"] == ip_a


def test_upnp_readback_cannot_ignore_an_executable_script_in_a_hidden_panel(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.hidden_upnp_assignment = True
    assert cli.main(["options", "set", "upnp=off", "--yes"]) == 10
    assert "read-back" in capsys.readouterr().err
    assert sum(r.kind == "write" for r in gateway.sent) == 1


def test_commented_upnp_values_do_not_verify_the_live_switch(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides[UPNP] = _upnp(1, 1).replace(
        "var enblMainUpnp = '1'; var enblSlvUpnp = '1';",
        "/* var enblMainUpnp = '0'; var enblSlvUpnp = '0'; */"
        " enblMainUpnp = loadFlag(0); enblSlvUpnp = loadFlag(1);",
    )
    assert cli.main(["options", "--json"]) == 6
    assert "not offered to this account" in capsys.readouterr().err
    assert not any(request.kind == "write" for request in gateway.sent)


@pytest.mark.parametrize(
    ("setting", "kind"),
    [
        ("disabled-apply", "upnp"),
        ("hidden-apply", "upnp"),
        ("read-only-table", "forward"),
        ("conditional-table", "forward"),
        ("quoted-table", "forward"),
        ("loop-header-table", "forward"),
        ("commented-handler", "dmz"),
    ],
)
def test_inactive_controls_refuse_to_plan_a_write(
    gateway: Gateway, capsys: pytest.CaptureFixture[str], setting: str, kind: str
) -> None:
    if kind == "upnp":
        args = ["options", "set", "upnp=off"]
        attr = "disabled" if setting == "disabled-apply" else "hidden"
        gateway.overrides[UPNP] = _upnp(1, 1).replace(
            '<button id="buttonApply"', f'<button {attr} id="buttonApply"'
        )
    elif kind == "forward":
        args = ["port-forward", "rm", "1"]
        page = _rules("forward", HOSTS)
        if setting == "read-only-table":
            page = page.replace('"portMappingInst", true,', '"portMappingInst", false,')
        elif setting == "quoted-table":
            page = page.replace("HWShowTableListByType(", "`HWShowTableListByType(")
            page = page.replace("Columns, Language, null);", "Columns, Language, null)`;")
        elif setting == "loop-header-table":
            page = page.replace("HWShowTableListByType(", "for (; false; HWShowTableListByType(")
            page = page.replace("Columns, Language, null);", "Columns, Language, null)) {}")
        else:
            page = page.replace(
                "HWShowTableListByType(", "if (canDelete) {\n HWShowTableListByType("
            )
            page = page.replace("Columns, Language, null);", "Columns, Language, null);\n}")
        gateway.overrides[H.PORT_MAPPING_ENHANCED] = page
    else:
        args = ["dmz", "set", "remove=1"]
        code = "RemoveInst('html/bbsp/dmz/dmz.asp', 'dmzInstrml');"
        gateway.overrides[H.DMZ_PAGE] = _rules("dmz", HOSTS).replace(code, f"/* {code} */")
    assert cli.main([*args, "--dry-run"]) == 6
    assert "not offered to this account" in capsys.readouterr().err
    assert not any(request.kind == "write" for request in gateway.sent)


def test_an_unrecognized_upnp_submit_script_does_not_produce_a_write(
    gateway: Gateway, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides[UPNP] = _upnp(1, 1).replace(
        'new stSpecParaArray("y.Enable"', 'new stSpecParaArray("y.Unknown"'
    )
    assert cli.main(["options", "set", "upnp=off", "--yes"]) == 6
    assert "not offered to this account" in capsys.readouterr().err
    assert not any(r.kind == "write" for r in gateway.sent)
