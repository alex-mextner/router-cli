"""doctor: the driver configured for a host against what the host really is, and the gateway
swap. The owner's case, reproduced: a Ubee entry in credentials.json, a Huawei ONT at the same
address, a Ubee in the inventory's history — doctor must say so, with the fix, and must not
send anything but GETs to the gateway."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fakelan import FakeLan
from huawei_fakes import HuaweiFake

from router_cli import cli, credentials
from router_cli.commands import doctor
from router_cli.commands._common import judge_driver
from router_cli.inventory import Inventory, Sighting, from_epoch
from router_cli.lan.sweep import Neighbor
from router_cli.models import RouterInfo

GATEWAY = "192.168.0.1"
OLD_UBEE = "40:23:43:ff:ee:dd"  # a Ubee OUI (the vendor line is looked up); obviously fake tail
NEW_HUAWEI = "a0:44:5c:ff:ee:dd"  # a Huawei OUI (the vendor line is looked up); fake tail
HUAWEI = ("huawei_hg8xxx", "HG8145X6-6Te")


# ── the decision table ──────────────────────────────────────────────────────
def test_nothing_configured_uses_what_was_detected() -> None:
    verdict = judge_driver(GATEWAY, None, HUAWEI, swapped=False)
    assert (verdict.name, verdict.ok) == ("huawei_hg8xxx", True)
    assert "detected HG8145X6-6Te" in verdict.detail and verdict.fix == ""


def test_the_configured_driver_agrees_with_the_probe() -> None:
    verdict = judge_driver(GATEWAY, ("huawei_hg8xxx", "credentials.json"), HUAWEI, swapped=False)
    assert (verdict.name, verdict.ok) == ("huawei_hg8xxx", True)


def test_a_host_no_driver_recognises_keeps_the_configured_driver() -> None:
    verdict = judge_driver(GATEWAY, ("ubee_evw32c", "credentials.json"), None, swapped=False)
    assert (verdict.name, verdict.ok) == ("ubee_evw32c", True)
    assert "not auto-detected" in verdict.detail


def test_nothing_configured_and_nothing_detected_is_an_error() -> None:
    verdict = judge_driver(GATEWAY, None, None, swapped=False)
    assert verdict.name is None and verdict.ok is False and "--driver" in verdict.fix


@pytest.mark.parametrize(
    ("source", "fix_has", "fix_lacks"),
    [
        (
            "credentials.json",
            "router login --driver huawei_hg8xxx --host 192.168.0.1 --user root",
            "",
        ),
        ("--driver", "drop --driver", "router login"),
        ("ROUTER_CLI_DRIVER", "ROUTER_CLI_DRIVER", "router login"),
    ],
)
def test_a_configured_driver_that_is_not_what_answers(
    source: str, fix_has: str, fix_lacks: str
) -> None:
    verdict = judge_driver(GATEWAY, ("ubee_evw32c", source), HUAWEI, swapped=False)
    assert verdict.name is None and verdict.ok is False  # the stale driver is not run
    assert source in verdict.detail and "ubee_evw32c" in verdict.detail
    assert "Huawei" in verdict.detail and "HG8145X6-6Te" in verdict.detail
    assert fix_has in verdict.fix and "router detect --host 192.168.0.1" in verdict.fix
    assert not fix_lacks or fix_lacks not in verdict.fix
    swapped = judge_driver(GATEWAY, ("ubee_evw32c", source), HUAWEI, swapped=True)
    assert "replaced" in swapped.detail and "replaced" not in verdict.detail


# ── doctor against a synthetic LAN ──────────────────────────────────────────
class Lan(SimpleNamespace):
    fake: HuaweiFake
    config: Path
    db: Path


@pytest.fixture
def lan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan) -> Lan:
    fake = HuaweiFake()
    fakelan.add(GATEWAY, NEW_HUAWEI, fake)
    monkeypatch.setattr(doctor, "default_gateway", lambda: GATEWAY)
    monkeypatch.setattr(
        doctor.sweep,
        "neighbors",
        lambda iface=None: {GATEWAY: Neighbor(GATEWAY, NEW_HUAWEI, "REACHABLE")},
    )
    return Lan(fake=fake, config=credentials.path().parent, db=Path(os.environ["ROUTER_CLI_DB"]))


def run_doctor(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, Any]]:
    code = cli.main(["doctor", "--host", GATEWAY, "--json", *argv])
    return code, json.loads(capsys.readouterr().out)


def row(data: dict[str, Any], name: str, section: str = "router") -> dict[str, Any]:
    (found,) = [c for c in data["checks"] if c["check"] == name and c["section"] == section]
    assert set(found) == {"section", "check", "ok", "detail", "fix"}  # the JSON shape is stable
    return found  # type: ignore[no-any-return]


def remember_the_old_ubee(lan: Lan, at: str = "2026-10-07T19:21:13+00:00") -> None:
    with Inventory(lan.db) as inv:
        inv.record_discovery([Sighting(OLD_UBEE, GATEWAY, facts={"net": {"gateway": 1}})], at=at)
        info = RouterInfo("ubee_evw32c", GATEWAY, "EVW32C-0N", "Ubee Interactive Corp.")
        inv.record_poll(info, [], None, at=at)


def test_the_owners_case_a_ubee_entry_a_huawei_box_a_swapped_gateway(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(NEW_HUAWEI, "ubee_evw32c", "admin", "old-ubee-password")
    remember_the_old_ubee(lan)
    code, data = run_doctor(capsys)
    driver = row(data, "driver")
    assert driver["ok"] is False and code == 10  # the router answered, not as that driver
    assert "ubee_evw32c" in driver["detail"] and "credentials.json" in driver["detail"]
    assert "Huawei" in driver["detail"] and "HG8145X6-6Te" in driver["detail"]
    assert "huawei_hg8xxx" in driver["detail"] and "replaced" in driver["detail"]
    assert "router login --driver huawei_hg8xxx --host 192.168.0.1 --user root" in driver["fix"]
    gateway = row(data, "gateway")
    assert gateway["ok"] is None  # a warning, not a failure of the setup itself
    for text in (OLD_UBEE, NEW_HUAWEI, "Huawei", "Chongqing Fugui", "2026-10-07", "EVW32C-0N"):
        assert text in gateway["detail"], text
    assert "router discover" in gateway["fix"]
    assert data["ok"] is False
    # the stale driver was never run against the Huawei, and nothing but GETs went out
    assert not lan.fake.sent
    assert lan.fake.gets.count("/") == 1
    assert not [p for p in lan.fake.gets if "Ubee" in p or "goform" in p or ".asp" in p]
    # the Ubee password never left credentials.json
    assert "old-ubee-password" not in json.dumps(data)


def test_the_plain_text_report_names_the_problem_and_the_fix(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(NEW_HUAWEI, "ubee_evw32c", "admin", "old-ubee-password")
    remember_the_old_ubee(lan)
    code = cli.main(["doctor", "--host", GATEWAY])
    out = capsys.readouterr().out
    assert code == 10
    assert "✗ driver" in out and "HG8145X6-6Te" in out
    assert "fix: run `router login --driver huawei_hg8xxx" in out
    assert "· gateway" in out and "403" not in out


def test_a_detected_box_without_credentials_says_how_to_log_in(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    code, data = run_doctor(capsys)
    driver = row(data, "driver")
    assert driver["ok"] is True and "huawei_hg8xxx (detected HG8145X6-6Te)" in driver["detail"]
    assert row(data, "credentials")["ok"] is None
    session = row(data, "session")
    assert session["ok"] is False and "router login" in session["fix"] and code == 8
    assert not lan.fake.sent  # no credentials: no login, not even a token request


def test_saved_credentials_for_the_right_driver_are_used_once_and_the_session_closed(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret")
    code, data = run_doctor(capsys)
    assert code == 0 and data["ok"] is True
    assert row(data, "driver")["detail"] == "huawei_hg8xxx (detected HG8145X6-6Te)"
    assert row(data, "credentials")["ok"] is True
    assert "HG8145X6-6Te" in row(data, "model")["detail"]
    assert lan.fake.logins == 1 and lan.fake.logouts == 1  # opened once, closed at the end


def test_a_bad_stored_password_is_tried_once_by_doctor(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "not-the-password")
    code, data = run_doctor(capsys)
    session = row(data, "session")
    assert code == 8 and session["ok"] is False and "1 of 3" in session["detail"] + session["fix"]
    assert lan.fake.logins == 1


def test_an_explicit_driver_flag_that_contradicts_the_probe(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    code, data = run_doctor(capsys, "--driver", "ubee")
    driver = row(data, "driver")
    assert code == 10 and driver["ok"] is False
    assert "--driver" in driver["detail"] and "drop --driver" in driver["fix"]
    assert not lan.fake.sent


def test_the_same_gateway_is_reported_unchanged(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    with Inventory(lan.db) as inv:
        inv.record_discovery(
            [Sighting(NEW_HUAWEI, GATEWAY, facts={"net": {"gateway": 1}})],
            at="2026-12-14T08:00:00+00:00",
        )
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret")
    _, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is True and NEW_HUAWEI in gateway["detail"] and gateway["fix"] == ""


def test_an_old_recorded_swap_is_history_not_a_warning(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    day = 86400
    with Inventory(lan.db) as inv:
        inv.record_discovery(
            [Sighting(OLD_UBEE, GATEWAY, facts={"net": {"gateway": 1}})],
            at=from_epoch(time.time() - 90 * day),
        )
        inv.record_discovery(
            [Sighting(NEW_HUAWEI, GATEWAY, facts={"net": {"gateway": 1}})],
            at=from_epoch(time.time() - 3 * day),
        )
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret")
    _, data = run_doctor(capsys)
    assert row(data, "gateway")["ok"] is True  # swapped long ago: nothing to act on
    # the same swap, with the old box seen as the gateway days ago, IS still news
    with Inventory(lan.db) as inv:
        recent = from_epoch(time.time() - 4 * day)
        inv.db.execute("UPDATE discovery SET updated_at = ? WHERE mac = ?", (recent, OLD_UBEE))
        inv.db.commit()
    _, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is None and "already recorded" in gateway["detail"]


def test_the_gateway_row_goes_quiet_once_the_new_router_has_been_polled(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    """The owner's sequence: `router login` (the credentials), `router discover` (the new MAC
    is the latest gateway sighting), then the first poll of the new box."""
    day = 86400
    remember_the_old_ubee(lan, at=from_epoch(time.time() - 4 * day))
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret")
    with Inventory(lan.db) as inv:
        sighting = Sighting(NEW_HUAWEI, GATEWAY, facts={"net": {"gateway": 1}})
        inv.record_discovery([sighting], at=from_epoch(time.time() - 3600))
    _, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is None and "already recorded" in gateway["detail"]
    assert "router inventory update" in gateway["fix"] and "re-run" not in gateway["fix"]
    with Inventory(lan.db) as inv:  # the hourly timer (or `router inventory update`) ran
        info = RouterInfo("huawei_hg8xxx", GATEWAY, "HG8145X6-6Te", "Huawei")
        inv.record_poll(info, [], None, at=from_epoch(time.time() - 60))
    _, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is True and gateway["fix"] == "" and NEW_HUAWEI in gateway["detail"]


def test_no_gateway_row_without_anything_to_compare_or_for_another_host(
    lan: Lan, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, data = run_doctor(capsys)
    assert not [c for c in data["checks"] if c["check"] == "gateway"]  # nothing recorded yet
    remember_the_old_ubee(lan)
    monkeypatch.setattr(doctor, "default_gateway", lambda: "192.168.0.99")  # we ask another box
    _, data = run_doctor(capsys)
    assert not [c for c in data["checks"] if c["check"] == "gateway"]


def test_the_last_poll_names_the_old_box_even_when_the_arp_table_is_silent(
    lan: Lan, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No MAC to compare: the inventory's last router poll still says what this address was."""
    remember_the_old_ubee(lan)
    monkeypatch.setattr(doctor.sweep, "neighbors", lambda iface=None: {})
    _, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is None and OLD_UBEE not in gateway["detail"]
    for text in ("Huawei HG8145X6-6Te", "huawei_hg8xxx", "2026-10-07", "ubee_evw32c EVW32C-0N"):
        assert text in gateway["detail"], text
    assert "router login --driver huawei_hg8xxx --host 192.168.0.1" in gateway["fix"]
    # and it is the likely reason a driver saved for this host does not fit the box
    credentials.store(NEW_HUAWEI, "ubee_evw32c", "admin", "old-ubee-password")
    _, data = run_doctor(capsys)
    assert "replaced" in row(data, "driver")["detail"]


def test_a_poll_of_the_same_kind_of_box_is_no_swap(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    with Inventory(lan.db) as inv:
        info = RouterInfo("huawei_hg8xxx", GATEWAY, "HG8145X6-6Te", "Huawei")
        inv.record_poll(info, [], None, at="2026-12-14T08:00:00+00:00")
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret")
    _, data = run_doctor(capsys)
    assert not [c for c in data["checks"] if c["check"] == "gateway"]


def test_the_doctor_still_works_when_the_host_is_not_a_known_router(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    lan.fake.login_html = lambda: "<html>nothing known</html>"  # type: ignore[method-assign]
    code, data = run_doctor(capsys)
    driver = row(data, "driver")
    assert code == 7 and driver["ok"] is False and "could not tell which router" in driver["detail"]
    assert "--driver" in driver["fix"]


# ── a repair command names what the user typed ──────────────────────────────
HTTPS_GATEWAY = f"https://{GATEWAY}:8443"


def test_the_login_hint_for_a_box_without_credentials_keeps_the_typed_scheme_and_user(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    lan.fake.base_url = HTTPS_GATEWAY
    code = cli.main(["doctor", "--host", HTTPS_GATEWAY, "--user", "ops", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 8
    fix = row(data, "credentials")["fix"]
    assert fix == f"run `router login --host {HTTPS_GATEWAY} --user ops`"


def test_the_login_hint_names_a_typed_address_and_stays_plain_for_the_gateway(
    lan: Lan, fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    _code, data = run_doctor(capsys)  # --host 192.168.0.1: the address is what the user typed
    assert row(data, "credentials")["fix"] == f"run `router login --host {GATEWAY}`"
    fakelan.gateway_ip = GATEWAY
    cli.main(["doctor", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert row(data, "credentials")["fix"] == "run `router login`"


def test_the_repair_for_a_stored_driver_the_box_contradicts_keeps_scheme_and_user(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.store(NEW_HUAWEI, "ubee_evw32c", "admin", "old-ubee-password")
    lan.fake.base_url = HTTPS_GATEWAY
    cli.main(["doctor", "--host", HTTPS_GATEWAY, "--user", "ops", "--json"])
    fix = row(json.loads(capsys.readouterr().out), "driver")["fix"]
    assert f"router login --driver huawei_hg8xxx --host {HTTPS_GATEWAY} --user ops" in fix
    assert f"`router detect --host {HTTPS_GATEWAY}` shows what answers" in fix


def test_a_gateway_answering_under_a_mac_its_login_reported_is_not_called_replaced(
    lan: Lan, capsys: pytest.CaptureFixture[str]
) -> None:
    """The inventory knew the Ubee under one MAC; the box now shows another that is far from it
    by number, but the login stored for it lists both: one box, not a swap."""
    with Inventory(lan.db) as inv:  # the gateway under its first MAC, polled as the same family
        inv.record_discovery(
            [Sighting(OLD_UBEE, GATEWAY, facts={"net": {"gateway": 1}})],
            at="2026-10-07T19:21:13+00:00",
        )
        inv.record_poll(RouterInfo("huawei_hg8xxx", GATEWAY, "HG"), [], None)
    credentials.store(NEW_HUAWEI, "huawei_hg8xxx", "root", "secret", macs=[OLD_UBEE])
    _code, data = run_doctor(capsys)
    gateway = row(data, "gateway")
    assert gateway["ok"] is True and "replaced" not in gateway["detail"]
