"""``router diagnose`` end to end on a fake host: the findings, the JSON contract, the exit codes,
what --no-active sends, and the adapter to the stored credentials and sibling modules."""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest
from diag_helpers import FOREIGN_IP, GATEWAY, IFACE, at, night_lines, nm_line
from diag_host import FakeProbes, make_host
from fakelan import FakeLan

from router_cli import credentials, routers
from router_cli._errors import EXIT_FINDINGS, NotLoggedInError, UsageError
from router_cli.commands import diagnose
from router_cli.diagnostics.devices import DeviceReport
from router_cli.diagnostics.facts import Contributed, Facts
from router_cli.inventory import Inventory
from router_cli.models import RouterInfo, Status, WanInfo


@pytest.fixture(autouse=True)
def no_real_inventory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "absent.sqlite3"))


def quiet(facts: Facts, inventory: Path | None, login: bool) -> Contributed:
    return Contributed()


def nightly(days: range) -> list[str]:
    lines: list[str] = []
    for d in days:
        lines += night_lines(date(2026, 12, d))
    return lines


def foreign_leases() -> list[str]:
    message = f"<info>  [1797441916.5212] dhcp4 ({IFACE}): state changed new lease, address="
    return [nm_line(at(16, 18, 25, 16), message + FOREIGN_IP)] + [
        nm_line(at(d, 9, 0), message + "192.0.2.56") for d in range(8, 16)
    ]


def diagnose_json(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
    *,
    journal: list[str] | None = None,
    probes: FakeProbes | None = None,
) -> tuple[int, dict[str, object]]:
    fake = probes or FakeProbes()
    code = diagnose.execute(
        [*argv, "--json"],
        system=make_host(journal=journal or []),
        probes=fake.bundle(),
        adapter=quiet,
    )
    return code, json.loads(capsys.readouterr().out)


def ids(data: dict[str, object]) -> list[str]:
    return [f["id"] for f in data["findings"]]  # type: ignore[attr-defined]


# ── what the owner's LAN showed ──────────────────────────────────────────────
def test_the_nightly_flap_and_the_foreign_lease_are_found_without_sending_anything(
    capsys: pytest.CaptureFixture[str],
) -> None:
    probes = FakeProbes()
    code, data = diagnose_json(
        ["--no-active", "--since", "14d"],
        capsys,
        journal=nightly(range(8, 17)) + foreign_leases(),
        probes=probes,
    )
    assert code == 0
    assert probes.calls == []  # --no-active: not a ping, not a query, not a DISCOVER
    assert {"link.recurring-outage", "dhcp.foreign-lease", "link.flaps"} <= set(ids(data))
    recurring = next(f for f in data["findings"] if f["id"] == "link.recurring-outage")  # type: ignore[attr-defined]
    assert "03:00:" in recurring["title"] and recurring["confidence"] == "CONFIRMED"
    assert any("Link is Down" in e["text"] for e in recurring["evidence"])
    foreign = next(f for f in data["findings"] if f["id"] == "dhcp.foreign-lease")  # type: ignore[attr-defined]
    assert FOREIGN_IP in " ".join(e["text"] for e in foreign["evidence"])
    statuses = {c["name"]: c["status"] for c in data["checks"]}  # type: ignore[attr-defined]
    assert statuses["reachability"] == statuses["dhcp-probe"] == "skipped"
    assert data["active"] is False


def test_an_active_run_finds_a_dead_gateway_and_a_router_in_factory_mode(
    capsys: pytest.CaptureFixture[str],
) -> None:
    probes = FakeProbes(down={GATEWAY}, on_link={"192.168.31.1"})
    code, data = diagnose_json([], capsys, probes=probes)
    assert code == 0
    found = ids(data)
    assert "net.gateway-unreachable" in found
    assert "network.factory-gateway" in found
    assert ("dhcp", IFACE) in probes.calls  # the DISCOVER ran, on the interface
    assert ("ping", "192.168.31.1", "on-link") in probes.calls
    assert not any(call[0] == "ping" and call[1] == "192.168.0.1" for call in probes.calls)


def test_a_healthy_network_has_no_findings_above_info(capsys: pytest.CaptureFixture[str]) -> None:
    code, data = diagnose_json([], capsys, probes=FakeProbes())
    assert code == 0
    assert data["summary"]["critical"] == 0  # type: ignore[index]


# ── the JSON contract ────────────────────────────────────────────────────────
def test_the_json_keys_are_the_documented_ones(capsys: pytest.CaptureFixture[str]) -> None:
    _, data = diagnose_json(
        ["--since", "14d"], capsys, journal=nightly(range(8, 17)) + foreign_leases()
    )
    assert list(data) == [
        "schema",
        "generated_at",
        "since",
        "active",
        "network",
        "summary",
        "checks",
        "findings",
    ]
    assert data["schema"] == 1 and data["since"] == "14d"
    assert list(data["network"]) == [  # type: ignore[call-overload]
        "interface",
        "address",
        "subnet",
        "gateway",
        "gateway_mac",
    ]
    assert list(data["summary"]) == ["critical", "warning", "info"]  # type: ignore[call-overload]
    assert list(data["checks"][0]) == ["name", "status", "detail"]  # type: ignore[index]
    finding = data["findings"][0]  # type: ignore[index]
    assert list(finding) == [
        "rank",
        "id",
        "severity",
        "title",
        "confidence",
        "owner_must_act",
        "source",
        "next_check",
        "evidence",
    ]
    assert list(finding["evidence"][0]) == ["at", "source", "text"]
    ranks = [f["rank"] for f in data["findings"]]  # type: ignore[attr-defined]
    assert ranks == list(range(1, len(ranks) + 1))
    order = {"critical": 0, "warning": 1, "info": 2}
    severities = [order[f["severity"]] for f in data["findings"]]  # type: ignore[attr-defined]
    assert severities == sorted(severities)  # most severe first


def test_the_text_report_shows_evidence_next_check_and_who_must_act(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = diagnose.execute(
        ["--no-active", "--since", "14d"],
        system=make_host(journal=nightly(range(8, 17))),
        probes=FakeProbes().bundle(),
        adapter=quiet,
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "#1 " in out and "link.recurring-outage" in out
    assert "evidence:" in out and "next check:" in out and "needs you:" in out
    assert "checks:" in out and "dhcp-probe" in out and "skipped" in out


# ── exit codes and arguments ─────────────────────────────────────────────────
def test_fail_on_turns_a_finding_into_exit_nine(capsys: pytest.CaptureFixture[str]) -> None:
    journal = nightly(range(8, 17))
    system = make_host(journal=journal)
    args = ["--no-active", "--since", "14d", "--json"]
    run = lambda *extra: diagnose.execute(  # noqa: E731
        [*args, *extra], system=system, probes=FakeProbes().bundle(), adapter=quiet
    )
    assert run() == 0
    assert run("--fail-on", "critical") == EXIT_FINDINGS
    assert run("--fail-on", "warning") == EXIT_FINDINGS
    quiet_system = make_host()
    assert (
        diagnose.execute(
            [*args, "--fail-on", "critical"],
            system=quiet_system,
            probes=FakeProbes().bundle(),
            adapter=quiet,
        )
        == 0
    )
    capsys.readouterr()


@pytest.mark.parametrize(
    "argv", [["--since", "banana"], ["--since", "0"], ["--target", "999.1.1.1"], ["--target", "x"]]
)
def test_bad_arguments_are_usage_errors(argv: list[str]) -> None:
    with pytest.raises(UsageError):
        diagnose.execute(argv, system=make_host(), probes=FakeProbes().bundle(), adapter=quiet)


def test_without_a_default_route_it_says_so_instead_of_guessing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    system = make_host()
    system.on("ip", "-j", "-4", "route", "show", out="[]")
    system.handlers.insert(0, system.handlers.pop())  # the newest answer wins
    code = diagnose.execute(
        ["--no-active"], system=system, probes=FakeProbes().bundle(), adapter=quiet
    )
    assert code == 0
    assert "no default-route interface" in capsys.readouterr().out


# ── the adapter: sibling modules ─────────────────────────────────────────────
@dataclass
class SiblingFinding:
    code: str
    severity: str
    title: str
    evidence: list[str]
    confidence: str
    next_check: str


def test_a_sibling_finding_is_converted_with_its_severity_confidence_and_source() -> None:
    raw = SiblingFinding("node-unreachable", "ERROR", "t", ["a", "b"], "confirmed", "do x")
    got = diagnose._sibling_finding(raw, "mesh", "mesh-health")  # type: ignore[arg-type]
    assert (got.id, got.severity, got.confidence, got.source) == (
        "mesh.node-unreachable",
        "critical",
        "CONFIRMED",
        "mesh-health",
    )
    assert [e.text for e in got.evidence] == ["a", "b"] and got.owner_must_act
    odd = SiblingFinding("x.y", "weird", "t", ["a"], "guess", "n")
    got = diagnose._sibling_finding(odd, "mesh", "m")  # type: ignore[arg-type]
    assert (got.id, got.severity, got.confidence) == ("x.y", "warning", "INFERRED")
    info = diagnose._sibling_finding(
        SiblingFinding("i", "info", "t", [], "CONFIRMED", "n"), "m", "m"
    )  # type: ignore[arg-type]
    assert not info.owner_must_act


@dataclass
class FakeNode:
    ip: str | None
    reachable: bool
    mode: str
    uptime_s: int | None
    model: str | None = "RD28"
    name: str | None = "second"


def fake_miwifi(calls: list[dict[str, object]], nodes: list[FakeNode]) -> SimpleNamespace:
    def mesh_health(*, timeout: float = 1.0, login: bool = False) -> SimpleNamespace:
        calls.append({"timeout": timeout, "login": login})
        finding = SiblingFinding(
            "router-mode", "warning", "node in router mode", ["wifi_ap=0"], "CONFIRMED", "x"
        )
        return SimpleNamespace(nodes=nodes, findings=[finding])

    return SimpleNamespace(mesh_health=mesh_health)


def test_mesh_health_is_called_with_only_the_arguments_it_accepts_and_feeds_the_readout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []
    nodes = [
        FakeNode("192.0.2.20", True, "ap", 90_000),
        FakeNode("192.0.2.13", False, "unknown", None),
    ]
    monkeypatch.setattr(diagnose.importlib, "import_module", lambda name: fake_miwifi(calls, nodes))
    contributed = Contributed()
    found = diagnose._mesh_findings(contributed, login=True)
    assert calls == [
        {"timeout": diagnose.MESH_TIMEOUT_S, "login": True}
    ]  # no `budget`: not accepted
    assert found is not None and [f.id for f in found] == ["mesh.router-mode"]
    (device,) = contributed.devices  # the node that did not answer is not a device report
    assert (device.address, device.mode, device.uptime_s) == ("192.0.2.20", "access point", 90_000)


def test_a_missing_sibling_module_degrades_to_the_inventory_only_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def gone(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(diagnose.importlib, "import_module", gone)
    assert diagnose._mesh_findings(Contributed(), login=False) is None
    facts = make_host_facts()
    assert diagnose._gateway_findings(facts, Path("/nonexistent")) is None


def make_host_facts() -> Facts:
    from diag_helpers import make_facts

    return make_facts(active=True)


# ── the adapter: stored credentials ──────────────────────────────────────────
class FakeOnt:
    name: ClassVar[str] = "fake_ont"
    title: ClassVar[str] = "Fake ONT"
    vendor: ClassVar[str] = "Fakewei"
    areas: ClassVar[dict[str, str]] = {"dhcp": "", "wifi-2g": "", "wifi-5g": ""}
    refuse = False
    events: ClassVar[list[str]] = []

    detected: tuple[str, str] | None = ("fake_ont", "HG-TEST")  # what GET-only detection names

    pinned: ClassVar[list[str]] = []  # the login flows the stored entry pinned

    def __init__(self, transport: object, creds: object) -> None:
        self.creds = creds

    def pin_flow(self, flow: str) -> None:
        FakeOnt.pinned.append(flow)

    def status(self) -> Status:
        FakeOnt.events.append("status")
        assert callable(self.creds) and self.creds() == ("root", "s3cret")
        if FakeOnt.refuse:
            raise NotLoggedInError(what="login refused", why="wrong password", how="router login")
        return Status(
            router=RouterInfo(driver="fake_ont", host=GATEWAY, model="HG-TEST", vendor="Fakewei"),
            uptime_s=39_555,
            wan=WanInfo(ipv4="203.0.113.7"),
            extra={
                "wan_connections": [{"internet": True, "status": "Connected", "ip": "203.0.113.7"}],
                "optical": {"link": "up", "rx_dbm": -19.5, "tx_dbm": 2.1},
            },
        )

    def read_area(self, name: str) -> dict[str, object]:
        FakeOnt.events.append(name)
        return {"enabled": name == "wifi-2g"} if name != "dhcp" else {"enabled": False}

    def end_session(self) -> bool:
        FakeOnt.events.append("end")
        return True


def store_credentials(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, *, password: str | None = "s3cret"
) -> None:
    entry = credentials.Entry("02:00:00:00:00:01", driver="fake_ont", username="root", flow="v2")
    fakelan.add(GATEWAY, entry.mac, SimpleNamespace(base_url=f"http://{GATEWAY}"))  # type: ignore[arg-type]

    def detect(transport: object) -> tuple[str, str] | None:
        FakeOnt.events.append("probe")
        return FakeOnt.detected

    monkeypatch.setattr(diagnose.drivers, "detect", detect)
    monkeypatch.setattr(routers, "entry_for_host", lambda host: entry)
    monkeypatch.setattr(credentials, "password_for", lambda mac, driver, user: password)
    monkeypatch.setattr(diagnose.drivers, "get", lambda name: FakeOnt)
    FakeOnt.events = []
    FakeOnt.pinned = []
    FakeOnt.refuse = False
    FakeOnt.detected = ("fake_ont", "HG-TEST")


def test_a_stored_credential_adds_the_gateways_own_readout(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    store_credentials(monkeypatch, fakelan)
    facts = make_host_facts()
    contributed = Contributed()
    status = diagnose._read_devices(facts, contributed, login=True)
    assert status.status == "ran" and "Fakewei HG-TEST" in status.detail
    (device,) = contributed.devices
    assert (device.uptime_s, device.wan_status, device.dhcp_enabled) == (39_555, "Connected", False)
    assert [(r.band, r.enabled) for r in device.radios] == [("2.4GHz", True), ("5GHz", False)]
    assert device.optics is not None and device.optics.rx_dbm == -19.5
    assert FakeOnt.events == [
        "probe",
        "status",
        "dhcp",
        "wifi-2g",
        "wifi-5g",
        "end",
    ]  # one detection GET, one login, logged out
    assert FakeOnt.pinned == ["v2"]  # the stored login flow reaches the driver that is opened


def test_a_login_whose_status_carries_no_uptime_still_counts_as_an_authenticated_read(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    store_credentials(monkeypatch, fakelan)
    with_uptime = FakeOnt.status

    def without_uptime(self: FakeOnt) -> Status:
        return dataclasses.replace(with_uptime(self), uptime_s=None)

    monkeypatch.setattr(FakeOnt, "status", without_uptime)
    contributed = Contributed()
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "ran" and "Fakewei HG-TEST" in status.detail
    assert [d.uptime_s for d in contributed.devices] == [None]


def test_a_mesh_node_known_only_from_its_public_answers_is_not_a_stored_credential_read(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan
) -> None:
    """A node's mode comes from the public ``init_info``: its report is no proof of a login."""
    store_credentials(monkeypatch, fakelan, password=None)
    contributed = Contributed()
    contributed.devices.append(
        DeviceReport(
            address="192.0.2.20",
            role="mesh-node",
            label="Xiaomi node at 192.0.2.20",
            driver="miwifi",
            mode="access point",
        )
    )
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "skipped" and "no credential is stored" in status.detail
    contributed.devices[0] = dataclasses.replace(contributed.devices[0], uptime_s=3600)
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "ran" and "Xiaomi node" in status.detail  # an admin read


def test_a_refused_login_is_one_attempt_and_a_degraded_status_not_a_failure(
    monkeypatch: pytest.MonkeyPatch,
    fakelan: FakeLan,
) -> None:
    store_credentials(monkeypatch, fakelan)
    FakeOnt.refuse = True
    contributed = Contributed()
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "degraded" and "login refused" in status.detail
    assert contributed.devices == []
    assert FakeOnt.events == ["probe", "status", "end"]  # a lockout counter is never spent twice


def test_without_a_stored_password_nothing_is_asked_and_nothing_is_reported(
    monkeypatch: pytest.MonkeyPatch,
    fakelan: FakeLan,
) -> None:
    store_credentials(monkeypatch, fakelan, password=None)
    contributed = Contributed()
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "skipped" and "router login" in status.detail
    assert FakeOnt.events == [] and contributed.devices == []
    monkeypatch.setattr(routers, "entry_for_host", lambda host: None)
    assert diagnose._read_devices(make_host_facts(), Contributed(), login=True).status == "skipped"


@pytest.mark.parametrize(
    "active, login, flag", [(True, False, "--no-login"), (False, True, "--no-active")]
)
def test_no_login_and_no_active_never_open_a_session(
    monkeypatch: pytest.MonkeyPatch, active: bool, login: bool, flag: str
) -> None:
    def forbidden(host: str) -> None:
        raise AssertionError("the credential store must not be read")

    monkeypatch.setattr(routers, "entry_for_host", forbidden)
    facts = make_host_facts()
    facts.active = active
    status = diagnose._read_devices(facts, Contributed(), login=login)
    assert status.status == "skipped" and flag in status.detail


@dataclass
class Change:
    mac: str = "02:00:00:00:00:01"
    vendor: str | None = "Huawei"
    previous: SimpleNamespace | None = field(
        default_factory=lambda: SimpleNamespace(
            mac="02:00:00:00:00:99", vendor="Ubee", last_seen="2026-10-07"
        )
    )
    recorded: bool = False


def test_a_gateway_swap_from_the_inventory_history_becomes_a_finding() -> None:
    facts = make_host_facts()
    got = diagnose._swap_finding(facts, Change())  # type: ignore[arg-type]
    assert got.id == "gateway.swapped" and got.severity == "warning"
    assert "from Ubee to Huawei" in got.title and got.source == "inventory-history"
    assert any("has not yet recorded" in e.text for e in got.evidence)
    assert diagnose._swap_finding(facts, Change(recorded=True)).severity == "info"  # type: ignore[arg-type]


def test_a_stored_credential_is_never_tried_on_a_box_the_driver_does_not_recognise(
    monkeypatch: pytest.MonkeyPatch,
    fakelan: FakeLan,
) -> None:
    store_credentials(monkeypatch, fakelan)
    FakeOnt.detected = ("huawei_hg8xxx", "HG-NEW")  # the Ubee was replaced by a Huawei
    contributed = Contributed()
    status = diagnose._read_devices(make_host_facts(), contributed, login=True)
    assert status.status == "degraded"
    # the verdict and the fix `router doctor` gives, not a bare "not what answers"
    assert (
        "fake_ont is stored for this router in credentials.json, but 192.0.2.1 is a Fakewei HG-NEW "
        "(driver huawei_hg8xxx)"
    ) in status.detail
    assert "router login --driver huawei_hg8xxx --host 192.0.2.1 --user root" in status.detail
    assert FakeOnt.events == ["probe"]  # one GET, no login, nothing to log out of
    assert contributed.devices == []


def test_a_box_no_driver_recognises_is_reported_without_a_guess(
    monkeypatch: pytest.MonkeyPatch,
    fakelan: FakeLan,
) -> None:
    store_credentials(monkeypatch, fakelan)
    FakeOnt.detected = None
    status = diagnose._read_devices(make_host_facts(), Contributed(), login=True)
    assert status.status == "degraded"
    assert "the stored driver fake_ont is not what answers at 192.0.2.1" in status.detail
    assert "router detect --host 192.0.2.1" in status.detail
    assert FakeOnt.events == ["probe"]


# ── the adapter: the readings it keeps ───────────────────────────────────────
def uptime_report(address: str, uptime_s: int | None) -> DeviceReport:
    return DeviceReport(address, "gateway", f"device at {address}", "fake", uptime_s=uptime_s)


def test_the_uptimes_a_diagnosis_read_are_kept_where_router_uptime_finds_the_restarts(
    tmp_path: Path,
) -> None:
    path = tmp_path / "inv.sqlite3"
    Inventory(path).close()  # an inventory that exists
    facts = make_host_facts()
    reports = [
        uptime_report(GATEWAY, 39_555),
        uptime_report("192.0.2.20", 90_000),
        uptime_report("192.0.2.13", None),
    ]
    diagnose._remember_uptimes(facts, path, reports)
    with Inventory(path) as inv:
        assert [(r.taken_at, r.uptime_s) for r in inv.uptime_readings(GATEWAY)] == [
            (facts.now, 39_555)
        ]
        assert [r.uptime_s for r in inv.uptime_readings("192.0.2.20")] == [90_000]
        assert inv.uptime_readings("192.0.2.13") == []  # it said nothing: nothing is kept


def test_the_gateways_uptime_read_with_a_stored_login_is_kept(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, tmp_path: Path
) -> None:
    store_credentials(monkeypatch, fakelan)
    monkeypatch.setattr(diagnose, "_mesh_findings", lambda contributed, login: None)
    path = tmp_path / "inv.sqlite3"
    Inventory(path).close()
    facts = make_host_facts()
    diagnose.adapt_siblings(facts, path, login=True)
    with Inventory(path) as inv:
        assert [r.uptime_s for r in inv.uptime_readings(GATEWAY)] == [39_555]


def test_a_diagnosis_never_creates_the_inventory_to_keep_a_reading(
    monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan, tmp_path: Path
) -> None:
    store_credentials(monkeypatch, fakelan)
    absent = tmp_path / "absent.sqlite3"
    diagnose.adapt_siblings(make_host_facts(), absent, login=True)
    assert not absent.exists()


def test_an_inventory_that_cannot_be_written_does_not_fail_the_diagnosis(tmp_path: Path) -> None:
    diagnose._remember_uptimes(make_host_facts(), tmp_path, [uptime_report(GATEWAY, 5)])


def test_a_dhcp_probe_that_may_not_run_is_a_limited_check_not_a_failed_diagnosis(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from router_cli.diagnostics.dhcp import ProbeResult

    refused = ProbeResult(
        "unavailable",
        reason="a DHCP client listens on UDP port 68, and this user may not bind it",
        hint="run it once as root (for example `sudo -E router diagnose`)",
    )
    code, data = diagnose_json([], capsys, probes=FakeProbes(dhcp_result=refused))
    assert code == 0
    limited = next(f for f in data["findings"] if f["id"] == "dhcp.probe-limited")  # type: ignore[attr-defined]
    assert limited["severity"] == "info" and "sudo -E router diagnose" in limited["next_check"]
    statuses = {c["name"]: c["status"] for c in data["checks"]}  # type: ignore[attr-defined]
    assert statuses["dhcp-probe"] == "degraded"
    assert statuses["reachability"] == "ran"  # everything else still ran
