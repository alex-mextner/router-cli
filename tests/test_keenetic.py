"""Keenetic (NDMS RCI): detection, the challenge-response login, every read and the static-lease
plans, against a fake router built from synthetic fixtures."""

from __future__ import annotations

import json
from typing import Any

import pytest
from helpers import UbeeFake, UbusFake, creds
from keenetic_fakes import (
    CHALLENGE,
    KEENETIC,
    REALM,
    FixedAuth,
    KeeneticFake,
    error,
)

from router_cli import drivers
from router_cli._errors import (
    MissingTargetError,
    NetworkError,
    NotLoggedInError,
    RouterError,
    UnsupportedError,
    UsageError,
)
from router_cli.drivers import detect
from router_cli.drivers.base import Capability, execute
from router_cli.drivers.keenetic import (
    SAVE,
    Challenge,
    Keenetic,
    challenge_key,
    rci_error,
    read_challenge,
    rows,
)
from router_cli.http import HttpRequest, HttpStatusError, render_requests

PC = "02:00:00:00:20:01"
PHONE = "02:00:00:00:20:02"
SENSOR = "02:00:00:00:20:03"
TABLET = "02:00:00:00:20:04"
MESH_CLIENT = "02:00:00:00:20:05"
EXTENDER = "02:00:00:00:30:01"
UNKNOWN_STATION = "02:00:00:00:20:09"


def driver(fake: KeeneticFake | None = None) -> tuple[Keenetic, KeeneticFake]:
    fake = fake or KeeneticFake()
    return Keenetic(fake, creds()), fake


# ── detection ────────────────────────────────────────────────────────────────
def test_detect_from_the_401_of_auth_alone() -> None:
    fake = KeeneticFake()
    assert detect(fake) == ("keenetic", REALM)
    assert fake.gets.count("/auth") == 1  # one GET, shared by the round; no login, nothing sent
    assert fake.sent == []


def test_detect_does_not_claim_other_vendors() -> None:
    assert Keenetic.probe(UbeeFake()) is None
    assert Keenetic.probe(UbusFake({})) is None
    assert detect(UbeeFake()) == ("ubee_evw32c", "EVW32C-0N")


def test_a_plain_401_or_404_is_not_a_keenetic() -> None:
    class Plain:
        base_url = "http://192.168.0.1"

        def __init__(self, status: int, headers: tuple[tuple[str, str], ...] = ()) -> None:
            self.status, self.headers = status, headers

        def get(self, path: str) -> str:
            raise error(self.status, self.headers)

        def send(self, request: HttpRequest) -> str:
            raise AssertionError("a probe must not send")

    assert Keenetic.probe(Plain(404)) is None
    # HTTP Basic realm of some other box: 401 but no X-NDM-Realm and no x-ndw scheme
    assert Keenetic.probe(Plain(401, (("WWW-Authenticate", 'Basic realm="router"'),))) is None
    assert Keenetic.probe(Plain(403, (("X-NDM-Realm", "x"),))) is None


def test_a_basic_realm_that_merely_mentions_ndw_is_not_a_keenetic() -> None:
    class Proxy:
        base_url = "http://192.168.0.1"

        def get(self, path: str) -> str:
            raise error(401, (("WWW-Authenticate", 'Basic realm="x-ndw2-interactive admin"'),))

        def send(self, request: HttpRequest) -> str:
            raise AssertionError("a probe must not send")

    assert Keenetic.probe(Proxy()) is None


def test_probe_works_on_the_ndw4_only_header() -> None:
    fake = KeeneticFake(ndw4=True, challenge=False)
    assert Keenetic.probe(fake) == "Keenetic"


def test_registered_with_aliases() -> None:
    assert drivers.get("zyxel").name == "keenetic"
    assert drivers.get("keenetic") is Keenetic
    keys = list(drivers.DRIVERS)
    assert keys.index("keenetic") < keys.index("openwrt")


# ── login ────────────────────────────────────────────────────────────────────
def test_challenge_key_matches_the_published_formula() -> None:
    # sha256(challenge + md5("admin:Keenetic Test:secret")), computed independently
    key = challenge_key("admin", "secret", Challenge(REALM, CHALLENGE, False))
    expected = "b28704d6c435943c26de4d926241336d0819c76b31c7d64fb09ce2eeece602d4"  # gitleaks:allow
    assert key == expected


def test_login_sends_one_hashed_post_and_never_the_password() -> None:
    d, fake = driver()
    d.login("admin", "secret")
    assert d.session_active() and fake.authed
    (post,) = fake.sent
    assert (post.method, post.path, post.kind) == ("POST", "/auth", "login")
    assert post.json_body["login"] == "admin"
    assert "secret" not in json.dumps(post.json_body)
    shown = render_requests([post], fake.base_url, show_secrets=False)
    assert "<redacted>" in shown and post.json_body["password"] not in shown


def test_wrong_password_is_one_attempt_and_a_diagnosed_error() -> None:
    d, fake = driver()
    with pytest.raises(NotLoggedInError) as exc:
        d.login("admin", "wrong")
    assert fake.logins == 1 and not d.session_active()
    assert "ndw4" not in exc.value.why


def test_wrong_password_on_a_router_that_also_offers_ndw4_says_so() -> None:
    d, _ = driver(KeeneticFake(ndw4=True))
    with pytest.raises(NotLoggedInError) as exc:
        d.login("admin", "wrong")
    assert "ndw4" in exc.value.why


def test_ndw4_only_router_is_refused_before_any_password_is_sent() -> None:
    d, fake = driver(KeeneticFake(ndw4=True, challenge=False))
    with pytest.raises(UnsupportedError) as exc:  # exit 6: nothing the user types can work
        d.login("admin", "secret")
    assert "ndw4" in exc.value.what and fake.sent == []
    with pytest.raises(UnsupportedError):
        d.preflight()


def test_an_address_that_answers_auth_without_a_challenge_stores_nothing() -> None:
    """A 200 to GET /auth is no proof of anything about the password: login refuses."""
    fake = KeeneticFake()
    fake.authed = True
    d, _ = driver(fake)
    with pytest.raises(NotLoggedInError, match="without asking"):
        d.login("admin", "whatever")
    assert fake.sent == [] and not d.session_active()


def test_a_200_login_answer_that_opens_no_session_is_not_a_login() -> None:
    d, fake = driver()
    fake.login_noop = True  # e.g. a proxy redirecting to an HTML sign-in page
    with pytest.raises(NotLoggedInError, match="did not open a session"):
        d.login("admin", "secret")
    assert not d.session_active()


def test_a_session_that_reads_html_instead_of_rci_is_not_a_login() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/version"] = "<html>sign in</html>"
    with pytest.raises(NotLoggedInError, match="did not open a session"):
        d.login("admin", "secret")
    assert not d.session_active()


def test_a_refused_login_is_never_repeated_by_the_next_read() -> None:
    """status() reads several paths; an optional one must not swallow the refusal and let the
    next read send a second login (the router blocks an address after repeated failures)."""
    for status in (401, 403, 429):
        d, fake = driver()
        fake.login_status = status
        with pytest.raises(NotLoggedInError):
            d.status()
        assert fake.logins == 1, status


def test_ndw4_only_with_legacy_headers_gets_no_ndw2_proof() -> None:
    d, fake = driver(KeeneticFake(ndw4=True, ndw2=False))
    with pytest.raises(UnsupportedError, match="ndw4"):
        d.login("admin", "secret")
    assert fake.sent == []


def test_preflight_names_the_realm_and_sends_nothing() -> None:
    d, fake = driver()
    note = d.preflight()
    assert note is not None and REALM in note and "asks again after a rejection" in note
    assert fake.sent == []


def test_reads_log_in_lazily_and_again_once_after_the_session_ran_out() -> None:
    d, fake = driver()
    d.uptime_s()
    assert fake.logins == 1
    d.uptime_s()
    assert fake.logins == 1
    fake.expire()
    now = d._clock()
    d._clock = lambda: now + 400  # idle for longer than the session lasts
    assert d.uptime_s() == 123456
    assert fake.logins == 2


def test_a_401_right_after_a_good_answer_is_a_permission_not_an_expired_session() -> None:
    d, fake = driver()
    fake.fail["/rci/show/mws/member"] = 401  # an account that may not read the mesh
    status = d.status()
    assert status.extra["mesh_members"] == [] and status.router.model
    assert fake.logins == 1
    with pytest.raises(RouterError, match="refuses this account"):
        d._get("/rci/show/mws/member")
    assert fake.logins == 1


def test_no_stored_credentials_is_a_login_hint() -> None:
    fake = KeeneticFake()
    with pytest.raises(NotLoggedInError) as exc:
        Keenetic(fake, None).uptime_s()
    assert "router login --driver keenetic" in exc.value.how
    assert fake.logins == 0


def test_a_session_the_router_keeps_refusing_does_not_loop() -> None:
    d, fake = driver()
    fake.password = "changed"  # stored login no longer valid
    with pytest.raises(NotLoggedInError):
        d.uptime_s()
    assert fake.logins == 1


def test_error_in_a_200_body_is_an_error() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/system"] = (
        '{"status":[{"status":"error","code":"1","message":"no such thing"}]}'
    )
    with pytest.raises(RouterError, match="failed"):
        d.uptime_s()


def test_rci_error_walks_nested_answers_and_ignores_messages() -> None:
    assert rci_error('{"status":[{"status":"message","message":"ok"}]}') is None
    assert rci_error('[{"ip":{"status":[{"status":"error","message":"bad"}]}}]') == "bad"
    assert rci_error("") is None and rci_error("not json") is None


def test_read_challenge_reads_the_headers_of_a_401() -> None:
    exc = HttpStatusError(
        "x",
        "",
        "",
        401,
        (
            ("X-NDM-Realm", "R"),
            ("X-NDM-Challenge", "c"),
            ("WWW-Authenticate", "x-ndw4-interactive"),
        ),
    )
    # ndw4 only: no ndw2 proof possible
    assert read_challenge(exc) == Challenge("R", "", True, ndw4_only=True)
    both = HttpStatusError(
        "x",
        "",
        "",
        401,
        (
            ("X-NDM-Realm", "R"),
            ("X-NDM-Challenge", "c"),
            ("WWW-Authenticate", 'x-ndw2-interactive realm="R", x-ndw4-interactive realm="R"'),
        ),
    )
    assert read_challenge(both) == Challenge("R", "c", True)
    assert read_challenge(error(500)) is None


# ── reads ────────────────────────────────────────────────────────────────────
def test_info_reports_model_firmware_and_every_mac_lan_first() -> None:
    d, fake = driver()
    info = d.info()
    assert info.model == "Test Router (KN-0000)"
    assert info.vendor == "Keenetic" and info.firmware == "5.0.12" and info.hardware == "KN-0000"
    assert info.host == "192.168.0.1"
    assert info.macs == [
        "02:00:00:00:10:00",  # Bridge0: the LAN MAC leads
        "02:00:00:00:10:03",  # the other bridge
        "02:00:00:00:10:01",
        "02:00:00:00:10:02",
        "02:00:00:00:10:10",
        "02:00:00:00:10:11",  # BSSID of the 2.4 GHz AP
        "02:00:00:00:10:20",
        "02:00:00:00:10:21",  # BSSID of the 5 GHz AP
    ]
    assert [r.kind for r in fake.sent] == ["login"]  # reads send nothing but the login


def test_info_survives_an_interface_list_the_account_may_not_read() -> None:
    d, fake = driver()
    fake.missing.add("/rci/show/interface")
    assert d.info().macs == [] and d.info().model


def test_status() -> None:
    d, _ = driver()
    status = d.status()
    assert status.uptime_s == 123456
    assert status.uptime_text == "1 days 10h:17m:36s"
    assert status.lan_ip == "192.168.0.1"
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.netmask, status.wan.gateway, status.wan.mac) == (
        "192.0.2.10",
        "255.255.255.0",
        "192.0.2.1",
        "02:00:00:00:10:02",
    )
    assert status.router.macs[0] == "02:00:00:00:10:00"
    radios = status.extra["wifi_radios"]
    assert [(r["name"], r["channel"], r["band"]) for r in radios] == [
        ("WifiMaster0", 6, "2.4GHz"),
        ("WifiMaster1", 36, "5GHz"),
    ]
    (member,) = status.extra["mesh_members"]
    assert member["mac"] == EXTENDER and member["mode"] == "extender"


def test_status_without_a_mesh_component() -> None:
    d, fake = driver()
    fake.missing.add("/rci/show/mws/member")
    assert d.status().extra["mesh_members"] == []


def test_mesh_members() -> None:
    d, _ = driver()
    (member,) = d.mesh_members()
    assert (member.name, member.model, member.firmware, member.ip) == (
        "Test Extender",
        "Test Extender (KN-0001)",
        "5.0.12",
        "192.168.0.2",
    )


def by_mac(d: Keenetic) -> dict[str, Any]:
    return {dev.mac: dev for dev in d.devices()}


def test_devices_are_the_connected_ones_one_row_per_mac() -> None:
    d, _ = driver()
    devices = d.devices()
    macs = [dev.mac for dev in devices]
    assert len(macs) == len(set(macs))
    assert all(dev.online for dev in devices)
    phone = by_mac(d)[PHONE]
    assert phone.ip == "192.168.0.51"  # not the offline Guest-bridge row, whose IP is 0.0.0.0
    assert phone.hostname == "Test Phone"
    assert TABLET not in macs  # registered but offline: the inventory stamps polled hosts as seen


def test_wifi_client_band_signal_and_rate_come_from_the_station_list() -> None:
    phone = by_mac(driver()[0])[PHONE]
    assert (phone.interface, phone.band) == ("wifi", "5GHz")
    assert phone.rssi_dbm == -50  # the live association, not the hotspot snapshot
    assert phone.speed_kbps == 780_000 and phone.mode == "11ac" and phone.connected_s == 130
    sensor = by_mac(driver()[0])[SENSOR]
    assert (sensor.interface, sensor.band, sensor.rssi_dbm) == ("wifi", "2.4GHz", -71)


def test_wired_mesh_and_unregistered_clients() -> None:
    devices = by_mac(driver()[0])
    pc = devices[PC]
    assert (pc.interface, pc.band, pc.ip, pc.online) == ("lan", None, "192.168.0.50", True)
    mesh = devices[MESH_CLIENT]
    assert (mesh.interface, mesh.rssi_dbm, mesh.mode) == ("wifi", -60, "11ax")
    assert mesh.band is None  # the AP is a satellite's: its radio is not ours
    station = devices[UNKNOWN_STATION]
    assert (station.interface, station.band, station.online) == ("wifi", "2.4GHz", True)
    assert devices[EXTENDER].hostname == "Test Extender"


def test_a_single_host_collapsed_to_an_object_is_still_read() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(
        {"host": {"mac": PC, "ip": "192.168.0.50", "active": "yes"}}
    )
    fake.missing.add("/rci/show/associations")
    (dev,) = d.devices()
    assert dev.mac == PC and dev.online


def test_client_data_from_the_router_is_sanitised() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(
        {
            "host": [
                {"mac": PC, "ip": "gateway.lan", "name": "pc\x1b[2Jx", "active": True},
                {"mac": PHONE, "ip": "192.168.0.51", "active": True, "uptime": "1e309"},
            ]
        }
    )
    fake.missing.add("/rci/show/associations")
    devices = by_mac(d)
    assert devices[PC].ip is None  # a name could resolve to the gateway
    assert devices[PC].hostname == "pc[2Jx"
    assert devices[PHONE].connected_s is None


def test_absurd_numbers_do_not_crash_a_read() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/system"] = '{"uptime": 1e309}'
    assert d.uptime_s() is None
    fake.overrides["/rci/show/ip/dhcp/bindings"] = json.dumps(
        {"lease": [{"mac": PHONE, "ip": "192.168.0.51", "expires": 10**15}]}
    )
    (lease,) = [x for x in d.leases() if x.mac == PHONE]
    assert lease.expires is None


def test_leases_dynamic_reservation_and_inactive_binding() -> None:
    leases = {lease.mac: lease for lease in driver()[0].leases()}
    assert leases[PC].kind == "reservation" and leases[PC].expires is None
    assert leases[PHONE].kind == "dynamic" and leases[PHONE].ip == "192.168.0.51"
    assert leases[PHONE].expires is not None and leases[PHONE].hostname == "test-phone"
    tablet = leases[TABLET]  # configured, never leased
    assert (tablet.kind, tablet.ip, tablet.active, tablet.hostname) == (
        "reservation",
        "192.168.0.54",
        False,
        "Old Tablet",
    )


def test_an_old_dynamic_lease_is_not_shown_as_the_new_reservation() -> None:
    d, fake = driver()
    fake.static.append({"mac": PHONE, "ip": "192.168.0.61"})  # reserved after it leased .51
    phone = [lease for lease in d.leases() if lease.mac == PHONE]
    assert {(x.ip, x.kind, x.active) for x in phone} == {
        ("192.168.0.51", "dynamic", True),
        ("192.168.0.61", "reservation", False),
    }


def test_an_unreadable_binding_table_is_an_error_not_an_empty_one() -> None:
    d, fake = driver()
    fake.fail["/rci/ip/dhcp/host"] = 500
    for call in (d.leases, d.reservations, lambda: d.plan_reserve(PHONE, "192.168.0.61", None)):
        with pytest.raises(HttpStatusError):
            call()
    with pytest.raises(HttpStatusError):
        d.plan_unreserve(PC)  # not "has no static lease"
    fake.fail["/rci/ip/dhcp/host"] = 404  # not "no bindings": a poll would clear reservations
    with pytest.raises(RouterError, match="static binding table") as exc:
        d.reservations()
    assert not isinstance(exc.value, HttpStatusError)
    with pytest.raises(RouterError, match="static binding table"):
        d.plan_unreserve(PC)
    # only the conflict check of a reservation and the display-only lease listing are lenient
    assert d.plan_reserve(PHONE, "192.168.0.61", None).steps
    assert d.leases()


def test_reservations_carry_the_registered_name() -> None:
    found = {r.mac: r for r in driver()[0].reservations()}
    assert (found[PC].ip, found[PC].name) == ("192.168.0.50", "Test PC")
    assert found[TABLET].ip == "192.168.0.54"


def test_a_station_row_without_signal_keeps_the_hotspot_values() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": PHONE, "ap": "WifiMaster1/AccessPoint0"}]}
    )
    phone = by_mac(d)[PHONE]
    assert (phone.rssi_dbm, phone.connected_s) == (-52, 120)


def test_a_bare_binding_whose_name_field_is_called_host_is_still_one_binding() -> None:
    d, fake = driver()
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps(
        {"mac": PC, "ip": "192.168.0.50", "host": "pc"}
    )
    assert [(r.mac, r.ip) for r in d.reservations()] == [(PC, "192.168.0.50")]


def test_a_single_binding_or_member_sent_as_a_bare_object_is_kept() -> None:
    d, fake = driver()
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps({"mac": PC, "ip": "192.168.0.50"})
    assert [(r.mac, r.ip) for r in d.reservations()] == [(PC, "192.168.0.50")]
    with pytest.raises(UsageError, match="already reserved"):
        d.plan_reserve(PHONE, "192.168.0.50", None)
    assert d.plan_unreserve(PC).steps
    fake.overrides["/rci/show/mws/member"] = json.dumps({"mac": EXTENDER, "mode": "extender"})
    assert [m.mac for m in d.mesh_members()] == [EXTENDER]


def test_deeply_nested_json_is_a_router_error_not_a_traceback() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/system"] = "[" * 100_000
    with pytest.raises(RouterError, match="not JSON"):
        d.uptime_s()
    assert rci_error("[" * 100_000) is None


def test_rows_accepts_every_shape_of_a_repeated_record() -> None:
    assert rows([{"a": 1}, 3], "x") == [{"a": 1}]
    assert rows({"x": [{"a": 1}]}, "x") == [{"a": 1}]
    assert rows({"x": {"a": 1}}, "x") == [{"a": 1}]
    assert rows(None, "x") == [] and rows("text", "x") == []


# ── write plans ──────────────────────────────────────────────────────────────
def test_reserve_plan_is_one_batch_with_save_and_an_answer_check() -> None:
    d, fake = driver()
    plan = d.plan_reserve("02-00-00-00-00-01", "192.168.0.60", None)
    request = plan.requests[0]
    assert (request.method, request.path, request.kind) == ("POST", "/rci/", "write")
    assert request.json_body == [
        {"ip": {"dhcp": {"host": {"mac": "02:00:00:00:00:01", "ip": "192.168.0.60"}}}},
    ]
    save = plan.requests[1]
    assert save.json_body == [SAVE]
    assert len(plan.deferred) == 3  # answer check, read-back, save
    assert plan.verified is False and not plan.destructive
    assert [r for r in fake.sent if r.kind == "write"] == []  # planning sends nothing


def test_reserve_with_a_name_registers_it_first() -> None:
    d, _ = driver()
    plan = d.plan_reserve(PHONE, "192.168.0.61", "Kitchen Phone")
    request = plan.requests[0]
    assert request.json_body[0] == {"known": {"host": {"mac": PHONE, "name": "Kitchen Phone"}}}
    assert request.json_body[1]["ip"]["dhcp"]["host"] == {"mac": PHONE, "ip": "192.168.0.61"}


def test_reserve_refuses_an_address_held_by_another_mac() -> None:
    d, _ = driver()
    with pytest.raises(UsageError, match="already reserved for 02:00:00:00:20:01"):
        d.plan_reserve(PHONE, "192.168.0.50", None)


def test_an_existing_binding_is_re_applied_and_saved_not_skipped() -> None:
    """A retry after a failed save must save again: the running config may hold a binding the
    flash does not."""
    d, _ = driver()
    plan = d.plan_reserve(PC, "192.168.0.50", None)
    assert plan.steps and "re-apply and save" in plan.summary
    assert plan.requests[1].json_body == [SAVE]


def test_reserve_rejects_a_bad_address() -> None:
    d, _ = driver()
    with pytest.raises(UsageError):
        d.plan_reserve(PC, "not-an-ip", None)


def test_unreserve_plan_negates_the_binding() -> None:
    d, _ = driver()
    plan = d.plan_unreserve(PC)
    request, save = plan.requests
    assert request.json_body == [{"ip": {"dhcp": {"host": {"mac": PC, "no": True}}}}]
    assert save.json_body == [SAVE]
    with pytest.raises(MissingTargetError):
        d.plan_unreserve(SENSOR)


def test_a_write_answered_with_an_error_status_fails_the_plan() -> None:
    d, fake = driver()
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    fake.write_answer = '{"status":[{"status":"error","message":"address is not in a pool"}]}'
    with pytest.raises(RouterError, match="refused"):
        execute(plan, fake)
    writes = [r for r in fake.sent if r.kind == "write"]
    assert len(writes) == 1  # the save was not sent after a refused change


def test_a_successful_reserve_and_unreserve_are_read_back() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    execute(d.plan_reserve(PHONE, "192.168.0.61", None), fake)
    assert {"mac": PHONE, "ip": "192.168.0.61"} in fake.static
    assert [r.json_body[0].get("system") is not None for r in fake.sent if r.kind == "write"] == [
        False,
        True,
    ]
    execute(d.plan_unreserve(PHONE), fake)
    assert all(b["mac"] != PHONE for b in fake.static)


def test_a_write_the_router_acknowledges_but_ignores_is_an_error() -> None:
    d, fake = driver()
    fake.apply_writes = False  # 200 with a message, nothing changed
    with pytest.raises(RouterError, match="not as requested"):
        execute(d.plan_reserve(PHONE, "192.168.0.61", None), fake)
    with pytest.raises(RouterError, match="not as requested"):
        execute(d.plan_unreserve(PC), fake)


def test_a_write_answered_with_html_is_an_error() -> None:
    d, fake = driver()
    fake.write_answer = "<html>sign in</html>"
    with pytest.raises(RouterError, match="not RCI JSON"):
        execute(d.plan_reserve(PHONE, "192.168.0.61", None), fake)


def test_a_blank_answer_to_a_live_write_is_an_error() -> None:
    d, fake = driver()
    fake.write_answer = ""
    with pytest.raises(RouterError, match="not RCI JSON"):
        execute(d.plan_unreserve(PC), fake)


def test_a_save_answered_with_valid_json_but_no_status_is_not_a_save() -> None:
    d, fake = driver()
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    answers = iter(['[{"status":[{"status":"message","message":"ok"}]}]', "null"])
    original = fake.send

    def send(request: HttpRequest) -> str:
        original(request)
        return next(answers)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="saving it failed"):
        execute(plan, fake)


def test_a_change_that_did_not_apply_is_never_saved() -> None:
    d, fake = driver()
    fake.apply_writes = False
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    with pytest.raises(RouterError, match="not as requested"):
        execute(d.plan_reserve(PHONE, "192.168.0.61", None), fake)
    sent = [r.json_body for r in fake.sent if r.kind == "write"]
    assert [SAVE] not in sent


def test_a_failed_save_says_the_change_is_live_but_unsaved() -> None:
    d, fake = driver()
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    answers = iter(
        [
            '[{"status":[{"status":"message","message":"ok"}]}]',
            '{"status":[{"status":"error","message":"flash busy"}]}',
        ]
    )
    fake.write_answer = ""
    original = fake.send

    def send(request: HttpRequest) -> str:
        original(request)
        return next(answers)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="saving it failed") as exc:
        execute(plan, fake)
    assert "a reboot undoes it" in exc.value.how


def test_a_name_the_router_ignores_is_an_error() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    execute(d.plan_reserve(PC, "192.168.0.50", "Workstation"), fake)  # applied: name read back
    assert fake.names[PC] == "Workstation"
    fake.names.clear()

    def ignore_known(commands: list[dict[str, object]]) -> None:
        fake.static = [b for b in fake.static if b["mac"] != PHONE] + [
            {"mac": PHONE, "ip": "192.168.0.61"}
        ]

    fake._apply = ignore_known  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="not as requested") as exc:
        execute(d.plan_reserve(PHONE, "192.168.0.61", "Kitchen Phone"), fake)
    assert "expected Kitchen Phone" in exc.value.why


def test_a_denied_optional_read_right_after_login_is_skipped_not_fatal() -> None:
    d, fake = driver()
    fake.fail["/rci/show/interface"] = 401  # the first read of status()/devices()
    assert d.status().router.model and d.devices()
    assert fake.logins == 1


def test_a_blank_or_unrelated_host_or_lease_list_is_an_error_not_no_devices() -> None:
    d, fake = driver()
    for path, call in (
        ("/rci/show/ip/hotspot", d.devices),
        ("/rci/show/ip/dhcp/bindings", d.leases),
    ):
        for body in (
            "",
            "null",
            '{"host": null, "lease": null}',
            "7",
            '{"host": "x", "lease": 0}',
            '["x"]',
            "{}",
            '{"host": {"unexpected": []}, "lease": {"unexpected": []}}',
            '{"host": {}, "lease": {}}',
        ):
            if body == "{}" and call == d.leases:
                continue  # a lease list with no lease may be `{}`: it is only displayed
            fake.overrides[path] = body
            with pytest.raises(RouterError, match="not in a recognised shape"):
                call()
        fake.overrides[path] = "[]"
    assert d.devices() is not None and d.leases() is not None  # an empty list is a valid table


def test_bindings_the_driver_cannot_read_are_an_error_not_an_empty_table() -> None:
    d, fake = driver()
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps([{"mac": PC, "ip": "not-an-ip"}])
    with pytest.raises(RouterError, match="no readable MAC"):
        d.reservations()


def test_an_empty_status_list_is_not_a_save_acknowledgement() -> None:
    from router_cli.drivers.keenetic import rci_ack

    assert rci_ack('{"status":[{"status":"message"}]}')
    assert not rci_ack('{"status":[]}') and not rci_ack("null") and not rci_ack("[]")


def test_a_read_back_that_fails_says_the_change_may_be_live_but_unsaved() -> None:
    d, fake = driver()
    plan = d.plan_unreserve(PC)
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    fake.fail["/rci/ip/dhcp/host"] = 500
    with pytest.raises(RouterError, match="could not be confirmed") as exc:
        execute(plan, fake)
    assert "NOT saved" in exc.value.how
    assert [SAVE] not in [r.json_body for r in fake.sent if r.kind == "write"]


def test_a_router_that_lost_the_session_is_not_mistaken_for_a_denied_path() -> None:
    d, fake = driver()
    d.status()
    assert fake.logins == 1
    fake.expire()  # the router restarted: every session is gone, a moment after a good read
    assert d.uptime_s() == 123456
    assert fake.logins == 2


def test_the_binding_table_in_an_unknown_shape_is_an_error() -> None:
    d, fake = driver()
    for body in (
        "null",
        "",
        '"<html>"',
        "7",
        '{"host": null}',
        '{"host": false}',
        '["x"]',
        "{}",
        '{"host": {}}',
        '{"host": {"unexpected": []}}',
        '{"unexpected": []}',
    ):
        fake.overrides["/rci/ip/dhcp/host"] = body
        for call in (d.reservations, d.leases, lambda: d.plan_reserve(PHONE, "192.168.0.61", None)):
            if body == "{}" and call is not d.reservations:
                continue  # the lease listing and the conflict check read `{}` as an empty table
            with pytest.raises(RouterError, match="not in a recognised shape"):
                call()
    for body in ("[]", '{"host": []}'):  # an explicit empty table is the only "none"
        fake.overrides["/rci/ip/dhcp/host"] = body
        assert d.reservations() == []


def test_a_missing_challenge_header_is_not_an_ndw4_only_router() -> None:
    """Both schemes are named, so ndw2 is offered; the missing header is a broken answer, not
    a reason to say "ndw4 only" (which tells the user to give up)."""
    both = 'x-ndw2-interactive realm="R", x-ndw4-interactive realm="R"'
    for headers in (
        (("X-NDM-Realm", "R"), ("WWW-Authenticate", both)),  # no challenge
        (("X-NDM-Challenge", "c"), ("WWW-Authenticate", both)),  # no realm
        (("WWW-Authenticate", both),),
    ):
        found = read_challenge(error(401, headers))  # type: ignore[arg-type]
        assert found is not None and not found.ndw4_only and found.ndw4_offered
        d = Keenetic(FixedAuth(headers), creds())
        for call in (d.preflight, lambda d=d: d.login("admin", "secret")):  # type: ignore[misc]
            with pytest.raises(RouterError, match="no login challenge"):
                call()
    only = (("WWW-Authenticate", 'x-ndw4-interactive realm="R"'),)
    assert read_challenge(error(401, only)).ndw4_only  # type: ignore[union-attr]
    with pytest.raises(UnsupportedError):
        Keenetic(FixedAuth(only), creds()).preflight()


def test_a_hanging_auth_does_not_stop_detection_before_openwrt() -> None:
    class AuthHangs:
        base_url = "http://192.0.2.1"

        def __init__(self) -> None:
            self.inner = UbusFake({})

        def get(self, path: str) -> str:
            if path == "/auth":
                raise NetworkError(what="timed out", why="no answer in 8 s", how="")
            return self.inner.get(path)

        def send(self, request: HttpRequest) -> str:
            raise AssertionError("a probe must not send")

    assert Keenetic.probe(AuthHangs()) is None
    assert detect(AuthHangs()) == ("openwrt", "OpenWrt")


def test_a_host_that_answers_nothing_is_unreachable_to_a_probe_that_runs_alone() -> None:
    """`diagnose` probes the stored driver directly: a stalled web server is "could not reach",
    not "this is another box"."""

    class Stalled:
        base_url = "http://192.0.2.1"

        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach 192.0.2.1", why="timed out", how="")

        def send(self, request: HttpRequest) -> str:
            raise AssertionError("a probe must not send")

    with pytest.raises(NetworkError):
        Keenetic.probe(Stalled())


def test_a_save_that_fails_at_transport_level_still_says_live_but_not_saved() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    original = fake.send

    def send(request: HttpRequest) -> str:
        if request.json_body == [SAVE]:
            raise NetworkError(what="timed out", why="no answer", how="")
        return original(request)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(NetworkError, match="saving it failed") as exc:  # exit code kept
        execute(plan, fake)
    assert "a reboot undoes it" in exc.value.how and "no answer" in exc.value.why
    assert "may or may not have been saved" in exc.value.how  # the reply, not the save, was lost
    assert {"mac": PHONE, "ip": "192.168.0.61"} in fake.static  # the live change was applied


def test_a_save_refused_with_an_http_error_says_the_change_is_not_saved() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    plan = d.plan_unreserve(PC)
    original = fake.send

    def send(request: HttpRequest) -> str:
        if request.json_body == [SAVE]:
            raise error(500)
        return original(request)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="saving it failed") as exc:
        execute(plan, fake)
    assert "a reboot undoes it until it is saved" in exc.value.how


def test_a_dry_run_still_shows_the_save_request() -> None:
    from router_cli.commands._common import plan_json

    d, _ = driver()
    save = '[{"system":{"configuration":{"save":{}}}}]'
    for plan in (d.plan_reserve(PHONE, "192.168.0.61", None), d.plan_unreserve(PC)):
        shown = plan_json(plan, "http://192.168.0.1", False, dry_run=True, executed=False)
        assert [r["body"] for r in shown["requests"]].count(save) == 1
        assert "system" in render_requests(plan.requests, "http://192.168.0.1", False)


def test_the_plans_warn_that_save_persists_the_whole_running_config() -> None:
    d, _ = driver()
    for plan in (d.plan_reserve(PHONE, "192.168.0.61", None), d.plan_unreserve(PC)):
        assert any("whole running configuration" in note for note in plan.notes)


def test_an_unauthenticated_wifi_station_is_not_connected() -> None:
    d, fake = driver()
    stranger = "02:00:00:00:20:0a"
    fake.overrides["/rci/show/associations"] = json.dumps(
        {
            "station": [
                {"mac": stranger, "ap": "WifiMaster0/AccessPoint0", "authenticated": False},
                {"mac": PHONE, "ap": "WifiMaster1/AccessPoint0", "authenticated": "no"},
            ]
        }
    )
    devices = by_mac(d)
    assert stranger not in devices and PHONE not in devices  # not even on the hotspot's say-so
    assert PC in devices


def test_a_hotspot_row_that_is_not_authenticated_is_not_connected() -> None:
    d, fake = driver()
    data = json.loads((KEENETIC / "hotspot.json").read_text())
    for row in data["host"]:
        if row["mac"] == SENSOR:
            row["authenticated"] = False
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(data)
    assert SENSOR not in by_mac(d)


@pytest.mark.parametrize(
    "bad",
    [
        "127.0.0.1",
        "169.254.10.1",
        "8.8.8.8",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "0.1.2.3",
    ],
)
def test_client_addresses_outside_the_lan_are_not_believed(bad: str) -> None:
    d, fake = driver()
    hotspot = json.loads((KEENETIC / "hotspot.json").read_text())
    for row in hotspot["host"]:
        if row["mac"] == PC:
            row["ip"] = bad
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(hotspot)
    assert by_mac(d)[PC].ip is None  # the device is still there, the address is not
    fake.overrides["/rci/show/ip/dhcp/bindings"] = json.dumps(
        {"lease": [{"mac": PHONE, "ip": bad, "expires": 100}]}
    )
    assert [x for x in d.leases() if x.mac == PHONE and x.ip == bad] == []
    fake.overrides["/rci/show/mws/member"] = json.dumps([{"mac": EXTENDER, "ip": bad}])
    assert d.mesh_members()[0].ip is None
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps([{"mac": PC, "ip": bad}])
    with pytest.raises(RouterError, match="no readable MAC"):
        d.reservations()


@pytest.mark.parametrize("good", ["10.0.0.5", "172.16.1.2", "192.168.0.5", "192.0.2.9"])
def test_private_client_addresses_are_kept(good: str) -> None:
    d, fake = driver()
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps([{"mac": PC, "ip": good}])
    assert [(r.mac, r.ip) for r in d.reservations()] == [(PC, good)]


def test_a_wired_host_is_not_hidden_by_a_rejected_station_with_its_mac() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": PC, "ap": "WifiMaster0/AccessPoint0", "authenticated": False}]}
    )
    pc = by_mac(d)[PC]
    assert (pc.interface, pc.online, pc.ip) == ("lan", True, "192.168.0.50")  # the cable stays


def test_a_mesh_client_is_not_dropped_by_this_routers_radio_rejecting_its_mac() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": MESH_CLIENT, "ap": "WifiMaster0/AccessPoint0", "authenticated": 0}]}
    )
    assert MESH_CLIENT in by_mac(d)


def test_a_host_the_hotspot_rejects_is_not_re_added_by_a_station_without_a_flag() -> None:
    d, fake = driver()
    hotspot = json.loads((KEENETIC / "hotspot.json").read_text())
    for row in hotspot["host"]:
        if row["mac"] == SENSOR:
            row["authenticated"] = False
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(hotspot)
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": SENSOR, "ap": "WifiMaster0/AccessPoint0", "rssi": -40}]}
    )
    assert SENSOR not in by_mac(d)
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": SENSOR, "ap": "WifiMaster0/AccessPoint0", "authenticated": True}]}
    )
    assert SENSOR in by_mac(d)  # the radio says it is authenticated: the explicit word wins


def test_tables_of_records_without_a_mac_are_not_an_empty_table() -> None:
    d, fake = driver()
    reads = {
        "/rci/show/ip/hotspot": d.devices,
        "/rci/show/ip/dhcp/bindings": d.leases,
        "/rci/ip/dhcp/host": d.reservations,
    }
    for path, call in reads.items():
        for body in ('{"host": [{}], "lease": [{}]}', "[{}]", '[{"mac": "zz"}]'):
            fake.overrides[path] = body
            with pytest.raises(RouterError, match="not in a recognised shape"):
                call()
        fake.overrides.pop(path)


def test_a_reservation_outside_the_lan_is_refused_before_anything_is_sent() -> None:
    d, fake = driver()
    for bad in ("8.8.8.8", "127.0.0.1", "169.254.1.1", "224.0.0.1"):
        with pytest.raises(UsageError, match="not an address a LAN client can have"):
            d.plan_reserve(PHONE, bad, "Name")
    assert fake.sent == []


@pytest.mark.parametrize("empty", [404, "{}"])
def test_the_first_reservation_works_on_a_router_that_shows_an_empty_table_oddly(
    empty: int | str,
) -> None:
    d, fake = driver()
    fake.static, fake.empty_answer = [], empty
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    with pytest.raises(RouterError, match=r"static binding table|not in a recognised shape"):
        d.reservations()  # a poll still does not believe it
    execute(d.plan_reserve(PHONE, "192.168.0.61", None), fake)  # the read-back sees the binding
    assert fake.static == [{"mac": PHONE, "ip": "192.168.0.61"}]
    assert [r.json_body[0].get("system") is not None for r in fake.sent if r.kind == "write"] == [
        False,
        True,
    ]


def test_removing_the_only_binding_on_such_a_router_is_not_saved_unconfirmed() -> None:
    """Whether a 404/`{}` after the removal means "now empty" is unknown: nothing is saved on a
    guess, and the message says what to do."""
    d, fake = driver()
    fake.static, fake.empty_answer = [{"mac": PC, "ip": "192.168.0.50"}], 404
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    with pytest.raises(RouterError, match="could not be confirmed") as exc:
        execute(d.plan_unreserve(PC), fake)
    assert "NOT saved" in exc.value.how and "system configuration save" in exc.value.how
    assert fake.static == []  # applied live
    assert [SAVE] not in [r.json_body for r in fake.sent if r.kind == "write"]


def test_an_address_another_mac_holds_is_caught_by_the_read_back_not_saved() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    fake.static = []
    fake.empty_answer = 404  # the conflict check reads this as empty ...
    plan = d.plan_reserve(PHONE, "192.168.0.50", None)
    fake.static = [{"mac": PC, "ip": "192.168.0.50"}]  # ... but the table was not
    original = fake._apply

    def apply(commands: list[dict[str, object]]) -> None:
        original(commands)
        fake.static.append({"mac": PC, "ip": "192.168.0.50"})  # the router kept the old owner

    fake._apply = apply  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="not as requested") as exc:
        execute(plan, fake)
    assert f"also held by {PC}" in exc.value.why and "do not save it" in exc.value.how
    assert [SAVE] not in [r.json_body for r in fake.sent if r.kind == "write"]


@pytest.mark.parametrize("flag", [1, "1", "yes", True, None, "maybe", 7, [1]])
def test_a_flag_that_is_not_a_no_does_not_hide_a_connected_station(flag: object) -> None:
    d, fake = driver()
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": PHONE, "ap": "WifiMaster1/AccessPoint0", "authenticated": flag}]}
    )
    assert PHONE in by_mac(d)


@pytest.mark.parametrize("flag", [0, "0", "no", False])
def test_every_spelling_of_no_is_a_rejected_station(flag: object) -> None:
    d, fake = driver()
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": PHONE, "ap": "WifiMaster1/AccessPoint0", "authenticated": flag}]}
    )
    assert PHONE not in by_mac(d)


def test_a_rejection_on_one_access_point_does_not_hide_the_client_on_another() -> None:
    d, fake = driver()  # the hotspot has the phone on WifiMaster1; it failed on WifiMaster0
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": PHONE, "ap": "WifiMaster0/AccessPoint0", "authenticated": False}]}
    )
    assert PHONE in by_mac(d)


def test_a_wifi_row_with_an_ssid_but_no_ap_is_kept_when_nothing_rejected_it() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(
        {"host": [{"mac": PC, "ip": "192.168.0.60", "active": True, "ssid": "Home"}]}
    )
    fake.overrides["/rci/show/associations"] = json.dumps({"station": []})
    (device,) = d.devices()
    assert (device.mac, device.ip, device.interface) == (PC, "192.168.0.60", "wifi")


def test_a_flagless_second_row_does_not_resurrect_a_rejected_station() -> None:
    d, fake = driver()
    stranger = "02:00:00:00:20:0a"
    ap = "WifiMaster0/AccessPoint0"
    for rows_ in (
        [{"mac": stranger, "ap": ap, "authenticated": False}, {"mac": stranger, "ap": ap}],
        [{"mac": stranger, "ap": ap}, {"mac": stranger, "ap": ap, "authenticated": False}],
    ):
        fake.overrides["/rci/show/associations"] = json.dumps({"station": rows_})
        assert stranger not in by_mac(d)


def test_a_mac_listed_twice_does_not_hide_who_holds_an_address() -> None:
    d, fake = driver()
    fake.static = [
        {"mac": TABLET, "ip": "192.168.0.50"},
        {"mac": TABLET, "ip": "192.168.0.51"},
        {"mac": PC, "ip": "192.168.0.52"},
    ]
    with pytest.raises(UsageError, match="already reserved for"):
        d.plan_reserve(PHONE, "192.168.0.50", None)


def test_a_read_back_with_a_second_binding_for_the_mac_is_not_as_requested() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    original = fake._apply

    def apply(commands: list[dict[str, object]]) -> None:
        original(commands)
        fake.static.append({"mac": PHONE, "ip": "192.168.0.99"})

    fake._apply = apply  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="not as requested"):
        execute(plan, fake)


def test_a_rejected_binding_does_not_echo_its_fields() -> None:
    d, fake = driver()
    fake.overrides["/rci/ip/dhcp/host"] = json.dumps(
        [{"mac": PC, "ip": {"password": "hunter2"}}, {"mac": PHONE, "ip": "hunter3"}]
    )
    with pytest.raises(RouterError) as exc:
        d.reservations()
    assert "hunter" not in str(exc.value) and "hunter" not in exc.value.why
    assert PC in exc.value.why


@pytest.mark.parametrize("answer", ["", "<html>proxy</html>", "null"])
def test_a_save_with_no_usable_answer_is_an_unknown_outcome(answer: str) -> None:
    d, fake = driver()
    plan = d.plan_reserve(PHONE, "192.168.0.61", None)
    answers = iter(['[{"status":[{"status":"message","message":"ok"}]}]', answer])
    original = fake.send

    def send(request: HttpRequest) -> str:
        original(request)
        return next(answers)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="saving it failed") as exc:
        execute(plan, fake)
    assert "may or may not have been saved" in exc.value.how


def test_an_active_host_without_a_readable_mac_is_skipped_the_others_kept() -> None:
    d, fake = driver()
    hotspot = json.loads((KEENETIC / "hotspot.json").read_text())
    hotspot["host"] += [
        {"mac": None, "ip": "192.168.0.98", "active": True},
        {"mac": "00:00:00:00:00:00", "ip": "192.168.0.99", "active": True},
    ]
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(hotspot)
    assert PC in by_mac(d) and len(d.devices()) == len(by_mac(d))


def test_a_device_the_radio_admits_after_a_rejected_row_keeps_what_the_hotspot_knew() -> None:
    d, fake = driver()
    hotspot = json.loads((KEENETIC / "hotspot.json").read_text())
    for row in hotspot["host"]:
        if row["mac"] == SENSOR:
            row["authenticated"] = False
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps(hotspot)
    fake.overrides["/rci/show/associations"] = json.dumps(
        {"station": [{"mac": SENSOR, "ap": "WifiMaster0/AccessPoint0", "authenticated": True}]}
    )
    sensor = by_mac(d)[SENSOR]
    assert (sensor.ip, sensor.hostname) == ("192.168.0.52", "test-sensor")
    # a dual-band client rejected on one radio and admitted on the other
    row = {"mac": PC, "ip": "192.168.0.60", "name": "Laptop", "ssid": "Home", "active": True}
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps({"host": [row]})
    fake.overrides["/rci/show/associations"] = json.dumps(
        {
            "station": [
                {"mac": PC, "ap": "WifiMaster1/AccessPoint0", "authenticated": False},
                {"mac": PC, "ap": "WifiMaster0/AccessPoint0", "authenticated": True},
            ]
        }
    )
    laptop = by_mac(d)[PC]
    assert (laptop.ip, laptop.hostname, laptop.band) == ("192.168.0.60", "Laptop", "2.4GHz")


def test_the_dynamic_lease_list_may_be_an_empty_object_the_binding_table_may_not() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/ip/dhcp/bindings"] = "{}"
    assert {lease.kind for lease in d.leases()} == {"reservation"}  # only the static bindings
    fake.overrides["/rci/ip/dhcp/host"] = "{}"
    with pytest.raises(RouterError, match="not in a recognised shape"):
        d.reservations()  # a plan or an inventory poll must not believe an unconfirmed "none"


@pytest.mark.parametrize("empty", [404, "{}"])
def test_the_lease_listing_still_works_when_the_binding_table_is_unconfirmed_empty(
    empty: int | str,
) -> None:
    """``leases()`` only displays: a router that answers 404 / `{}` for an empty table is
    listed with its dynamic leases (none of them reserved) instead of failing the command."""
    d, fake = driver()
    fake.static, fake.empty_answer = [], empty
    assert {lease.mac for lease in d.leases()} >= {PHONE}  # the dynamic leases are still listed
    with pytest.raises(RouterError):
        d.reservations()
    fake.static, fake.empty_answer = [], 500  # any other failure is still an error
    with pytest.raises(RouterError):
        d.leases()


def test_a_rejected_table_does_not_echo_its_payload() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/ip/hotspot"] = json.dumps([{"user": "admin", "password": "hunter2"}])
    with pytest.raises(RouterError) as exc:
        d.devices()
    assert "hunter2" not in str(exc.value) and "hunter2" not in exc.value.why


def test_a_gateway_error_on_the_save_is_an_unknown_outcome_not_a_refusal() -> None:
    d, fake = driver()
    fake.write_answer = '[{"status":[{"status":"message","message":"ok"}]}]'
    original = fake.send

    def send(request: HttpRequest) -> str:
        if request.json_body == [SAVE]:
            raise error(504)
        return original(request)

    fake.send = send  # type: ignore[method-assign]
    with pytest.raises(RouterError, match="saving it failed") as exc:
        execute(d.plan_unreserve(PC), fake)
    assert "may or may not have been saved" in exc.value.how
    assert "could not be confirmed" in exc.value.what and not isinstance(exc.value, NetworkError)


def test_a_host_that_is_down_altogether_is_still_a_network_error_to_detect() -> None:
    class Down:
        base_url = "http://192.0.2.1"

        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach 192.0.2.1", why="timed out", how="")

        def send(self, request: HttpRequest) -> str:
            raise AssertionError("a probe must not send")

    with pytest.raises(NetworkError):
        detect(Down())


def test_a_login_whose_answer_was_lost_is_a_spent_attempt() -> None:
    d, fake = driver()
    fake.login_exception = NetworkError(what="timed out", why="", how="")
    with pytest.raises(NetworkError):
        d.status()
    assert fake.logins == 1  # the optional interface read did not hide it from the next read
    with pytest.raises(NetworkError):
        d.devices()
    assert fake.logins == 1


def test_a_version_record_served_without_a_session_does_not_verify_a_login() -> None:
    """A proxy answering the login POST with 200 and serving /rci/show/version to anyone: the
    session check also needs GET /auth to stop asking for a login."""
    d, fake = driver()
    fake.login_noop = True
    original = fake.get

    def get(path: str) -> str:
        if path == "/rci/show/version":
            return (KEENETIC / "version.json").read_text()
        return original(path)

    fake.get = get  # type: ignore[method-assign]
    with pytest.raises(NotLoggedInError, match="did not open a session"):
        d.login("admin", "secret")


def test_a_200_that_is_an_rci_error_is_not_a_session() -> None:
    d, fake = driver()
    fake.overrides["/rci/show/version"] = '{"status":[{"status":"error","message":"denied"}]}'
    with pytest.raises(NotLoggedInError, match="did not open a session"):
        d.login("admin", "secret")
    fake.expire()
    fake.overrides["/rci/show/version"] = "{}"
    with pytest.raises(NotLoggedInError, match="did not open a session"):
        d.login("admin", "secret")


def test_router_text_is_sanitised_before_it_reaches_a_terminal() -> None:
    fake = KeeneticFake()
    d, _ = driver(fake)
    exc = HttpStatusError(
        "x", "", "", 401, (("X-NDM-Realm", "Evil\x1b[2JRealm"), ("X-NDM-Challenge", "c"))
    )
    found = read_challenge(exc)
    assert found is not None and found.realm == "Evil\x1b[2JRealm" and found.shown == "Evil[2JRealm"
    fake.overrides["/rci/show/version"] = json.dumps({"model": "M\x1b]0;x\x07odel", "title": "1"})
    fake.authed = True
    assert d.info().model == "M]0;xodel"


def test_absurd_uptimes_are_none() -> None:
    d, fake = driver()
    for value in ("1" * 400, 100000000000, "1e309", -5):
        fake.overrides["/rci/show/system"] = json.dumps({"uptime": value})
        assert d.uptime_s() is None


def test_capabilities_are_what_is_implemented() -> None:
    caps = Keenetic.capabilities
    assert Capability.RESERVE in caps and Capability.LOGIN in caps
    assert Capability.REBOOT not in caps and Capability.PORT_FORWARD not in caps
    d, _ = driver()
    with pytest.raises(Exception, match="does not support"):
        d.plan_reboot()
