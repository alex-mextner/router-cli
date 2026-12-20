"""TP-Link: the encrypted-LuCI web UI (AES+RSA and RSA-only flavours) and the legacy /userRpm
UI, against fakes that act as the router (see tp_link_fakes). Fixtures are synthetic; the
protocol shapes come from TP-Link's public web UI and third-party write-ups, so these tests
prove the driver against that reading, not against firmware."""

from __future__ import annotations

import json
import re
import time
import types
from typing import Any

import pytest
from helpers import FIXTURES, creds
from tp_link_fakes import (
    BASE,
    DIR,
    PWD_D,
    PWD_N,
    SEQ,
    SIGN_D,
    SIGN_N,
    TEST_LOGIN,
    LegacyFake,
    LuciFake,
    http_error,
    page,
    rsa_decrypt,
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
from router_cli.drivers import tp_link
from router_cli.drivers.base import Deferred, WritePlan, execute
from router_cli.drivers.tp_link import TpLink
from router_cli.drivers.tp_link_crypto import (
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    pkcs7_unpad,
    rsa_encrypt_hex,
    rsa_encrypt_pieces_hex,
)
from router_cli.drivers.tp_link_legacy import js_array
from router_cli.http import DryRunTransport, HttpRequest


def driver(fake: Any, user: str = "admin", login: str = TEST_LOGIN) -> TpLink:
    return TpLink(fake, creds(user, login))


def logged_in(fake: Any) -> TpLink:
    d = driver(fake)
    d.login("admin", TEST_LOGIN)
    return d


class Site:
    """A host that serves a path -> text/status table (an int is an HTTP error)."""

    def __init__(self, pages: dict[str, str | int]) -> None:
        self.base_url = BASE
        self.pages = pages
        self.gets: list[str] = []

    def get(self, path: str) -> str:
        self.gets.append(path)
        answer = self.pages.get(path, 404)
        if isinstance(answer, int):
            raise http_error(answer, path)
        return answer

    def send(self, request: HttpRequest) -> str:
        raise AssertionError("a probe must be GET-only")


# ── ciphers ──────────────────────────────────────────────────────────────────
def test_aes_matches_the_nist_cbc_vector() -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    assert aes_cbc_encrypt(key, iv, plain)[:16].hex() == "7649abac8119b246cee98e9b12e9197d"


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 255])
def test_aes_round_trip_pads_and_unpads(size: int) -> None:
    key, iv = b"1234567890123456", b"6543210987654321"
    data = bytes(range(size % 256)) if size < 256 else b"x" * size
    encrypted = aes_cbc_encrypt(key, iv, data)
    assert len(encrypted) % 16 == 0 and len(encrypted) > len(data)
    assert aes_cbc_decrypt(key, iv, encrypted) == data


def test_aes_rejects_a_wrong_key_instead_of_returning_garbage() -> None:
    encrypted = aes_cbc_encrypt(b"1234567890123456", b"6543210987654321", b"hello")
    with pytest.raises(ValueError):
        aes_cbc_decrypt(b"6543210987654321", b"6543210987654321", encrypted)
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x00" * 16)


def test_rsa_encryption_is_pkcs1_v15_and_randomised() -> None:
    first = rsa_encrypt_hex(b"k=1&i=2", SIGN_N, 0x10001)
    second = rsa_encrypt_hex(b"k=1&i=2", SIGN_N, 0x10001)
    assert first != second and len(first) == 128
    assert rsa_decrypt(first, SIGN_N, SIGN_D) == b"k=1&i=2"
    with pytest.raises(ValueError):
        rsa_encrypt_hex(b"x" * 54, SIGN_N, 0x10001)  # 512-bit key: 53 bytes at most


def test_signature_is_cut_in_53_character_pieces() -> None:
    sign = rsa_encrypt_pieces_hex("a" * 120, SIGN_N, 0x10001)
    assert len(sign) == 3 * 128  # 53 + 53 + 14


# ── legacy page arrays ───────────────────────────────────────────────────────
def test_js_array_survives_a_dash_before_a_letter_and_single_quotes() -> None:
    text = "var xs = new Array('02-00-00', 'TL-WR841N', -5, -x, - , \"a-b\");"
    assert js_array(text, "xs") == ["02-00-00", "TL-WR841N", -5, "a-b"]


@pytest.mark.parametrize(
    "value", ["\u00b2", "9" * 30, "99999999999", "-5", "0", "", "1:2", "x:y:z"]
)
def test_a_lease_time_that_is_not_a_plausible_duration_is_none(value: str) -> None:
    assert tp_link._remaining_s(value) is None
    assert tp_link._remaining_s("01:00:00") == 3600 and tp_link._remaining_s("90") == 90


def test_js_array_reads_strings_and_numbers_and_skips_comments() -> None:
    text = (
        '<!--<script>var xs = new Array("commented", 9);</script>-->\n'
        'var xs = new Array(\n"a\\"b", 7, -1, "c;d (e)",\n0,0 );\nvar ys = new Array(1);'
    )
    assert js_array(text, "xs") == ['a"b', 7, -1, "c;d (e)", 0, 0]
    assert js_array(text, "ys") == [1]
    assert js_array(text, "zs") is None


# ── detection ────────────────────────────────────────────────────────────────
def test_probe_recognises_the_encrypted_luci_shell_without_sending_anything() -> None:
    site = Site({"/": page("index.html")})
    assert TpLink.probe(site) == "router"
    assert site.gets == ["/"]


def test_probe_follows_a_redirect_shell_to_the_login_page_and_names_a_model() -> None:
    shell = page("index.html").replace("<title", "<!-- Archer AX50 --><title")
    site = Site({"/": page("root_redirect.html"), "/webpages/login.html": shell})
    assert TpLink.probe(site) == "Archer AX50"
    assert site.gets == ["/", "/webpages/login.html"]
    mercusys = Site({"/": page("index.html") + "<!-- Mercusys MR60X -->"})
    assert TpLink.probe(mercusys) == "Mercusys MR60X"


def test_probe_recognises_the_legacy_ui_by_its_paths() -> None:
    assert TpLink.probe(Site({"/": page("legacy/root.html")})) == "TL-WR841N"


def test_probe_recognises_a_legacy_router_behind_a_401_wall_only_with_a_canary() -> None:
    specific = Site({"/": 401, "/userRpm/Index.htm": 401})  # a nonexistent page is a 404
    assert TpLink.probe(specific) == "router"
    assert specific.gets == ["/", "/userRpm/Index.htm", tp_link.CANARY_PATH]
    wall = Site({"/": 401, "/userRpm/Index.htm": 401, tp_link.CANARY_PATH: 401})
    assert TpLink.probe(wall) is None  # everything is 401: that says nothing about TP-Link
    assert TpLink.probe(Site({"/": 401})) is None


def test_probe_does_not_claim_other_vendors() -> None:
    ubee = (FIXTURES / "ubee" / "login.asp").read_text(encoding="utf-8", errors="replace")
    huawei = (FIXTURES / "huawei" / "login.asp").read_text(encoding="utf-8")
    luci = '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />'
    openwrt_with_webpages = '<link href="/luci-static/a.css"><a href="webpages/x.html">x</a>'
    for text in (ubee, huawei, luci, openwrt_with_webpages, "<html>something else</html>", ""):
        assert TpLink.probe(Site({"/": text, "/webpages/login.html": page("index.html")})) is None
    assert TpLink.probe(Site({})) is None


def test_an_unreachable_host_is_not_an_unknown_router() -> None:
    class Down(Site):
        def get(self, path: str) -> str:
            raise NetworkError(what="could not reach", why="", how="")

    with pytest.raises(NetworkError):
        TpLink.probe(Down({}))


def test_registry_detects_tp_link_and_keeps_the_others() -> None:
    assert drivers.detect(LuciFake()) == ("tp_link", "router")
    assert drivers.detect(LegacyFake()) == ("tp_link", "TL-WR841N")
    huawei = (FIXTURES / "huawei" / "login.asp").read_text(encoding="utf-8")
    assert drivers.detect(Site({"/": huawei}))[0] == "huawei_hg8xxx"  # type: ignore[index]
    luci = '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" />'
    assert drivers.detect(Site({"/": luci})) == ("openwrt", "OpenWrt")
    assert drivers.get("tplink") is TpLink and drivers.get("tp-link") is TpLink


# ── modern login ─────────────────────────────────────────────────────────────
def test_aes_login_does_the_documented_handshake() -> None:
    fake = LuciFake()
    d = driver(fake)
    assert not d.session_active()
    d.login("admin", TEST_LOGIN)  # the fake decrypts and verifies sign, counter, MD5, body
    assert d.session_active() and fake.logins == 1
    assert [r.path.split("form=")[1].split("&")[0] for r in fake.sent] == ["keys", "auth", "login"]
    assert all(r.method == "POST" for r in fake.sent)
    for request in fake.sent:
        wire = request.body().decode() + request.path
        assert TEST_LOGIN not in wire
        assert request.kind == "login"
    assert fake.sent[-1].secret_fields == {"sign", "data"}


def test_login_asks_for_a_fresh_key_each_time() -> None:
    fake = LuciFake()
    d = driver(fake)
    d.login("admin", TEST_LOGIN)
    first = (fake.aes_key, fake.aes_iv)
    d.login("admin", TEST_LOGIN)
    assert (fake.aes_key, fake.aes_iv) != first and fake.logins == 2


def test_rsa_only_login_encrypts_the_password_and_reads_plain_json() -> None:
    fake = LuciFake(aes=False)
    d = logged_in(fake)
    assert [r.path.split("form=")[1].split("&")[0] for r in fake.sent] == [
        "keys",
        "auth",
        "login",
    ]
    login = fake.sent[-1]
    assert TEST_LOGIN not in login.body().decode()
    assert login.secret_fields == {"password"}
    assert d.info().firmware.startswith("1.0.0 Build")
    read = fake.sent[-1]
    assert read.json_body == {"operation": "read"} and read.kind == "read"


@pytest.mark.parametrize("mode", ["http500", "html", "partial"])
def test_a_broken_handshake_is_not_mistaken_for_rsa_only_firmware(mode: str) -> None:
    fake = LuciFake()
    fake.auth_mode = mode
    with pytest.raises(RouterError) as caught:
        driver(fake).login("admin", TEST_LOGIN)
    assert "no password was sent" in caught.value.how
    # the credential-bearing request is never sent in a guessed dialect
    assert [r.path.split("form=")[1].split("&")[0] for r in fake.sent] == ["keys", "auth"]
    assert fake.logins == 0


@pytest.mark.parametrize("mode", ["http404", "refused", "empty"])
def test_a_router_that_says_it_has_no_signing_form_is_rsa_only(mode: str) -> None:
    fake = LuciFake(aes=False)
    fake.auth_mode = mode
    d = driver(fake)
    d.login("admin", TEST_LOGIN)
    assert (
        d.session_active()
        and fake.sent[-1].json_body is None
        and fake.sent[-1].fields[0][0] == "operation"
    )


@pytest.mark.parametrize("stok", ["../x", "a?b=c", "a b", "", "x" * 200])
def test_a_session_token_that_is_not_one_path_segment_is_refused(stok: str) -> None:
    class Odd(LuciFake):
        def _ok(self, data: Any, *, encrypt: bool = False) -> str:
            if isinstance(data, dict) and "stok" in data:
                data = {"stok": stok}
            return super()._ok(data, encrypt=encrypt)

    d = driver(Odd())
    with pytest.raises(RouterError) as caught:
        d.login("admin", TEST_LOGIN)
    assert "do not retry" in caught.value.how and not d.session_active()


def test_wrong_password_is_reported_once_with_the_lockout_counters() -> None:
    fake = LuciFake(login="another-password")
    d = driver(fake)
    with pytest.raises(NotLoggedInError) as caught:
        d.login("admin", TEST_LOGIN)
    assert "login failed" in caught.value.why and "attemptsAllowed=9" in caught.value.why
    assert "failureCount=1" in caught.value.why
    assert fake.logins == 1 and not d.session_active()
    with pytest.raises(NotLoggedInError):
        d.info()  # the stored password is the wrong one: still exactly one more attempt
    assert fake.logins == 2


def test_a_too_long_password_is_a_usage_error_not_a_traceback() -> None:
    fake = LuciFake(login="x" * 200)
    with pytest.raises(UsageError):
        driver(fake).login("admin", "x" * 200)
    assert fake.logins == 0


def test_a_host_that_is_not_json_is_a_router_error_not_a_login_rejection_loop() -> None:
    class Html(LuciFake):
        def send(self, request: HttpRequest) -> str:
            return "<html>nope</html>"

    with pytest.raises(RouterError) as caught:
        driver(Html()).login("admin", TEST_LOGIN)
    assert "not JSON" in caught.value.why


def test_preflight_is_get_only_and_names_the_flow() -> None:
    fake = LuciFake()
    text = driver(fake).preflight()
    assert text is not None and "once" in text and "RSA" in text
    assert not fake.sent
    assert "Authorization-cookie" in (driver(LegacyFake()).preflight() or "")


def test_login_demands_a_tp_link_host() -> None:
    with pytest.raises(RouterError):
        driver(Site({"/": "<html>other</html>"})).login("admin", TEST_LOGIN)


# ── modern reads ─────────────────────────────────────────────────────────────
def test_info_reports_lan_then_radio_then_wan_macs() -> None:
    info = logged_in(LuciFake()).info()
    assert info.model == "Archer AX-Synthetic" and info.vendor == "TP-Link"
    assert info.firmware.startswith("1.0.0 Build 20200101")
    assert info.hardware == "Archer AX-Synthetic v1.0"
    assert info.macs == [
        "02:00:00:00:aa:01",  # LAN
        "02:00:00:00:aa:03",  # 2.4 GHz radio
        "02:00:00:00:aa:04",  # 5 GHz radio
        "02:00:00:00:aa:02",  # WAN
    ]


def test_info_survives_a_firmware_without_the_optional_pages() -> None:
    data = {k: v for k, v in LuciFake().data.items() if k == "admin/status?form=all"}
    info = logged_in(LuciFake(data=data)).info()
    assert info.macs == ["02:00:00:00:aa:01", "02:00:00:00:aa:02"]
    assert info.model == ""  # the probe found no model name either


def test_status_fills_wan_lan_and_never_invents_an_uptime() -> None:
    d = logged_in(LuciFake())
    status = d.status()
    assert status.uptime_s is None and d.uptime_s() is None
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.netmask, status.wan.gateway) == (
        "192.0.2.10",
        "255.255.255.0",
        "192.0.2.1",
    )
    assert status.wan.dns == ["198.51.100.53"]  # 0.0.0.0 is "none", not a server
    assert status.wan.mac == "02:00:00:00:aa:02"
    assert status.lan_ip == "192.168.0.1"
    assert status.extra["wan_uptime_s"] == 86400
    assert status.extra["access_devices_wired_count"] == 1


def test_one_command_asks_the_router_once_per_page() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    d.status()
    d.info()
    assert fake.reads.count("admin/status?form=all") == 1


def test_devices_merge_the_client_lists_the_statistics_and_the_dhcp_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = types.SimpleNamespace(
        time=lambda: 1_000_000.0, strftime=time.strftime, localtime=time.localtime
    )
    monkeypatch.setattr(tp_link, "time", clock)
    by_mac = {dev.mac: dev for dev in logged_in(LuciFake()).devices()}
    assert sorted(by_mac) == [f"02:00:00:00:00:{n}" for n in ("10", "11", "12", "13", "14", "15")]
    wired = by_mac["02:00:00:00:00:10"]
    assert (wired.interface, wired.band, wired.ip, wired.hostname) == (
        "lan",
        None,
        "192.168.0.50",
        "synthetic-pc",
    )
    assert wired.lease_expires == time.strftime(
        "%Y-%m-%dT%H:%M:%S", time.localtime(1_000_000 + 7200)
    )
    phone = by_mac["02:00:00:00:00:11"]
    assert (phone.interface, phone.band) == ("wifi", "5GHz")
    assert phone.lease_expires == time.strftime(
        "%Y-%m-%dT%H:%M:%S", time.localtime(1_000_000 + 5400)
    )
    assert by_mac["02:00:00:00:00:12"].band == "2.4GHz"
    assert by_mac["02:00:00:00:00:12"].hostname is None  # the router's "Unknown"
    assert by_mac["02:00:00:00:00:13"].band == "2.4GHz"  # guest network
    assert by_mac["02:00:00:00:00:14"].interface == "wifi"  # only in the statistics
    only_dhcp = by_mac["02:00:00:00:00:15"]
    assert (only_dhcp.ip, only_dhcp.hostname, only_dhcp.lease_expires) == (
        "192.168.0.55",
        None,
        None,
    )


def test_the_optional_statistics_page_never_breaks_devices() -> None:
    fake = LuciFake()
    rows = fake.data["admin/wireless?form=statistics"]
    fake.data["admin/wireless?form=statistics"] = {"list": rows}
    assert "02:00:00:00:00:14" in {d.mac for d in logged_in(fake).devices()}
    fake = LuciFake()
    fake.data["admin/wireless?form=statistics"] = {"unexpected": 1}
    assert len(logged_in(fake).devices()) == 5  # the statistics-only client is the one missing


def test_leases_and_reservations() -> None:
    d = logged_in(LuciFake())
    reservations = d.reservations()
    assert [(r.mac, r.ip, r.name) for r in reservations] == [
        ("02:00:00:00:00:10", "192.168.0.50", "desk")
    ]  # the disabled rule is not in effect
    leases = {lease.mac: lease for lease in d.leases()}
    assert leases["02:00:00:00:00:10"].kind == "reservation"
    assert leases["02:00:00:00:00:11"].kind == "dynamic"
    assert leases["02:00:00:00:00:15"].expires is None  # Permanent
    assert len(leases) == 3


@pytest.mark.parametrize("shape", [[], {}, {"list": []}])
def test_an_empty_reservation_table_comes_in_three_shapes(shape: Any) -> None:
    fake = LuciFake()
    fake.data["admin/dhcps?form=reservation"] = shape
    assert logged_in(fake).reservations() == []


def test_a_table_wrapped_in_a_key_is_read_too() -> None:
    fake = LuciFake()
    fake.data["admin/dhcps?form=reservation"] = {"list": fake.data["admin/dhcps?form=reservation"]}
    assert len(logged_in(fake).reservations()) == 1


def test_a_table_answer_with_no_list_is_a_diagnosed_error() -> None:
    fake = LuciFake()
    fake.data["admin/dhcps?form=reservation"] = {"unexpected": 1}
    with pytest.raises(RouterError):
        logged_in(fake).reservations()


# ── modern session ───────────────────────────────────────────────────────────
def test_reads_log_in_with_the_stored_credentials_first() -> None:
    fake = LuciFake()
    d = driver(fake)
    assert d.status().lan_ip == "192.168.0.1"
    assert fake.logins == 1


def test_no_stored_credentials_is_a_diagnosed_login_error() -> None:
    d = TpLink(LuciFake())
    with pytest.raises(NotLoggedInError) as caught:
        d.status()
    assert "router login --driver tp_link" in caught.value.how


def test_a_session_the_router_dropped_is_replaced_once() -> None:
    fake = LuciFake()
    d = driver(fake)
    d.reservations()  # the session has worked
    fake.expire_after = fake.served
    assert len(d.leases()) == 3  # the next page was refused: one renewal, then it answers
    assert fake.logins == 2


@pytest.mark.parametrize(
    ("status", "code"), [(403, ""), (401, ""), (200, "timeout")], ids=["403", "401", "errorcode"]
)
def test_every_way_the_router_says_the_session_is_gone_is_one_renewal(
    status: int, code: str
) -> None:
    fake = LuciFake()
    fake.expire_status, fake.expire_code = status, code
    d = driver(fake)
    d.reservations()
    fake.expire_after = fake.served
    assert len(d.leases()) == 3 and fake.logins == 2


def test_a_session_that_cannot_be_replaced_is_an_error_not_a_loop() -> None:
    fake = LuciFake()
    d = driver(fake)
    d.reservations()  # the session has worked
    fake.expire_after = fake.served
    fake.login_pw = "changed-meanwhile"
    with pytest.raises(NotLoggedInError):
        d.leases()
    assert fake.logins == 2


def test_one_command_renews_a_session_at_most_once() -> None:
    fake = LuciFake()
    d = driver(fake)
    d.reservations()
    fake.expire_after = fake.served
    d.devices()  # first drop: renewed
    assert fake.logins == 2
    fake.expire_after = fake.served  # another admin takes over again, on another page
    with pytest.raises(RouterError):
        d.leases()
    assert fake.logins == 2


def test_a_page_the_router_denies_is_not_a_reason_to_log_in_again() -> None:
    fake = LuciFake()
    fake.deny_forms = {"admin/firmware?form=upgrade"}
    info = driver(fake).info()  # the optional page is simply missing
    assert info.model == "" and info.macs
    assert fake.logins == 1


def test_a_session_that_never_worked_is_not_renewed() -> None:
    fake = LuciFake()
    fake.deny_forms = {"admin/status?form=all"}
    with pytest.raises(RouterError):
        driver(fake).status()
    assert fake.logins == 1


def test_an_encrypted_session_accepts_no_plain_success() -> None:
    fake = LuciFake()
    fake.plain_success = True  # something that is not the router answers in clear
    with pytest.raises(RouterError) as caught:
        logged_in(fake).reservations()
    assert "not encrypted" in caught.value.what


def test_errors_never_carry_the_session_token() -> None:
    class Fails(LuciFake):
        def send(self, request: HttpRequest) -> str:
            if "form=client" in request.path:
                raise http_error(500, request.path)
            return super().send(request)

    fake = Fails()
    d = logged_in(fake)
    with pytest.raises(RouterError) as caught:
        d.leases()
    text = f"{caught.value.what} {caught.value.why}"
    assert "HTTP 500" in text and ";stok=<session>" in text and fake.stok not in text


def test_a_locked_login_says_for_how_long_and_a_wrong_one_says_what_was_counted() -> None:
    locked = LuciFake()
    locked.lock_seconds = 280
    with pytest.raises(NotLoggedInError) as caught:
        driver(locked).login("admin", TEST_LOGIN)
    assert "locked" in caught.value.what and "280 s" in caught.value.why
    assert "do not retry" in caught.value.how


def test_a_login_the_router_fails_with_http_500_is_not_called_a_bad_password() -> None:
    fake = LuciFake()
    fake.login_http_status = 500
    with pytest.raises(RouterError) as caught:
        driver(fake).login("admin", TEST_LOGIN)
    assert not isinstance(caught.value, NotLoggedInError)
    assert "may be right" in caught.value.how and fake.logins == 1


def test_end_session_logs_out_only_a_session_this_driver_opened() -> None:
    fake = LuciFake()
    d = driver(fake)
    assert d.end_session() is False and fake.logouts == 0
    d.login("admin", TEST_LOGIN)
    assert d.end_session() is True and fake.logouts == 1
    assert fake.sent[-1].kind == "logout" and not d.session_active()
    assert d.end_session() is False


def test_a_failed_logout_never_fails_the_command() -> None:
    class Broken(LuciFake):
        def send(self, request: HttpRequest) -> str:
            if request.kind == "logout":
                raise NetworkError(what="gone", why="", how="")
            return super().send(request)

    d = driver(Broken())
    d.login("admin", TEST_LOGIN)
    assert d.end_session() is False and not d.session_active()


# ── modern writes ────────────────────────────────────────────────────────────
def descriptions(plan: WritePlan) -> list[str]:
    return [step.description for step in plan.steps if isinstance(step, Deferred)]


def test_reserving_an_address_is_a_plan_and_nothing_is_sent_by_the_driver() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    plan = d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", "nas")
    assert fake.writes == []
    assert plan.verified is False and not plan.destructive
    # the plan shows the plaintext body and never a request carrying the session token
    assert plan.requests == [] and "operation=insert" in descriptions(plan)[0]
    assert fake.stok not in "".join(descriptions(plan))
    execute(plan, fake)
    (sent,) = fake.writes
    assert sent["operation"] == "insert"
    entry = json.loads(sent["new"])
    assert entry["mac"] == "02-00-00-00-00-20" and entry["ip"] == "192.168.0.60"
    assert entry["comment"] == entry["hostname"] == "nas" and entry["enable"] == "on"
    assert [r.kind for r in fake.sent if r.path.endswith("form=reservation")] == ["write"]


def test_after_a_write_the_driver_reports_the_table_as_it_now_is() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    assert [r.ip for r in d.reservations()] == ["192.168.0.50"]
    execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", "nas"), fake)
    assert sorted(r.ip for r in d.reservations()) == ["192.168.0.50", "192.168.0.60"]
    execute(d.plan_unreserve("02:00:00:00:00:10"), fake)
    assert [r.ip for r in d.reservations()] == ["192.168.0.60"]


def test_a_write_the_router_rejects_is_an_error_not_a_success() -> None:
    fake = LuciFake()
    fake.write_mode = "reject"
    d = logged_in(fake)
    with pytest.raises(RouterError) as caught:
        execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None), fake)
    assert "invalid parameters" in caught.value.why


def test_a_write_the_router_accepts_and_drops_is_an_error() -> None:
    fake = LuciFake()
    fake.write_mode = "drop"
    d = logged_in(fake)
    with pytest.raises(RouterError) as caught:
        execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None), fake)
    assert "does not show the change" in caught.value.what
    with pytest.raises(RouterError):
        execute(d.plan_unreserve("02:00:00:00:00:10"), fake)  # the row is still there


def test_an_empty_answer_to_a_live_write_is_an_error() -> None:
    fake = LuciFake()
    fake.empty_write_answer = True
    d = logged_in(fake)
    with pytest.raises(RouterError):
        execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None), fake)


@pytest.mark.parametrize(
    ("mac", "ip", "name"),
    [
        ("02:00:00:00:00:10", "192.168.0.50", "renamed"),  # a rename at the same address
        ("02:00:00:00:00:16", "192.168.0.56", None),  # re-enabling a disabled rule
    ],
)
def test_a_dropped_rename_or_re_enable_is_not_called_done(
    mac: str, ip: str, name: str | None
) -> None:
    fake = LuciFake()
    fake.write_mode = "drop"
    d = logged_in(fake)
    plan = d.plan_reserve(mac, ip, name)
    assert plan.steps  # the old row alone is not "already reserved"
    with pytest.raises(RouterError) as caught:
        execute(plan, fake)
    assert "does not show the change" in caught.value.what


def test_a_rename_and_a_re_enable_that_the_router_applies_are_verified() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    execute(d.plan_reserve("02:00:00:00:00:10", "192.168.0.50", "renamed"), fake)
    execute(d.plan_reserve("02:00:00:00:00:16", "192.168.0.56", None), fake)
    names = {r.mac: r.name for r in d.reservations()}
    assert names["02:00:00:00:00:10"] == "renamed" and "02:00:00:00:00:16" in names


def test_a_name_kept_only_in_hostname_is_not_wiped_by_a_move() -> None:
    fake = LuciFake()
    fake.data["admin/dhcps?form=reservation"][0].pop("comment")
    fake.data["admin/dhcps?form=reservation"][0]["hostname"] = "desk2"
    d = logged_in(fake)
    execute(d.plan_reserve("02:00:00:00:00:10", "192.168.0.70", None), fake)
    assert json.loads(fake.writes[0]["new"])["comment"] == "desk2"


def test_unreserve_uses_the_index_the_table_has_when_it_is_sent() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    plan = d.plan_unreserve("02:00:00:00:00:10")
    rows = fake.data["admin/dhcps?form=reservation"]
    rows.reverse()  # another admin reordered the table after the plan was made
    execute(plan, fake)
    assert fake.writes[0]["index"] == "1"
    assert [r["mac"] for r in fake.data["admin/dhcps?form=reservation"]] == ["02-00-00-00-00-16"]


def test_unreserve_of_a_row_that_vanished_sends_nothing() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    plan = d.plan_unreserve("02:00:00:00:00:10")
    fake.data["admin/dhcps?form=reservation"].pop(0)
    with pytest.raises(RouterError) as caught:
        execute(plan, fake)
    assert "changed since the plan" in caught.value.what and fake.writes == []


@pytest.mark.parametrize(("aes", "flavour"), [(True, "AES-encrypted and signed"), (False, "JSON")])
def test_the_dry_run_text_names_the_flavour_and_shows_no_session(aes: bool, flavour: str) -> None:
    from router_cli.commands import _common as C

    fake = LuciFake(aes=aes)
    plan = logged_in(fake).plan_reserve("02:00:00:00:00:20", "192.168.0.60", "nas")
    import contextlib
    import io

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        C.print_plan(plan, BASE, False)
    text = out.getvalue()
    assert flavour in text and "operation=insert" in text and "then:" in text
    assert fake.stok not in text and "sign=" not in text


def test_a_dry_run_records_the_write_and_sends_nothing() -> None:
    fake = LuciFake()
    dry = DryRunTransport(fake)
    d = TpLink(dry, creds("admin", TEST_LOGIN))
    plan = d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None)
    execute(plan, dry)  # run_plan never gets here for --dry-run; even then nothing is built
    assert dry.recorded == [] and fake.writes == []


def test_reserving_a_moved_mac_updates_its_rule() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    execute(d.plan_reserve("02:00:00:00:00:10", "192.168.0.70", None), fake)
    (sent,) = fake.writes
    assert sent["operation"] == "update" and sent["key"] == "02-00-00-00-00-10"
    assert json.loads(sent["new"])["ip"] == "192.168.0.70"
    assert json.loads(sent["old"])["ip"] == "192.168.0.50"
    assert json.loads(sent["new"])["comment"] == "desk"  # the name is kept


def test_reserving_what_is_already_reserved_changes_nothing() -> None:
    plan = logged_in(LuciFake()).plan_reserve("02:00:00:00:00:10", "192.168.0.50", None)
    assert plan.steps == [] and "nothing to do" in plan.summary


def test_reserving_a_taken_address_is_refused() -> None:
    with pytest.raises(UsageError):
        logged_in(LuciFake()).plan_reserve("02:00:00:00:00:20", "192.168.0.50", None)


def test_unreserve_names_the_row_and_its_index() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    execute(d.plan_unreserve("02:00:00:00:00:10"), fake)
    (sent,) = fake.writes
    assert (sent["operation"], sent["key"], sent["index"]) == ("remove", "02-00-00-00-00-10", "0")
    with pytest.raises(MissingTargetError):
        d.plan_unreserve("02:00:00:00:00:99")


def test_rsa_only_writes_are_json() -> None:
    fake = LuciFake(aes=False)
    d = logged_in(fake)
    execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None), fake)
    assert fake.writes[0]["operation"] == "insert"
    assert next(r for r in fake.sent if r.kind == "write").json_body["operation"] == "insert"


# ── legacy UI ────────────────────────────────────────────────────────────────
def test_legacy_login_sends_one_md5_cookie_and_keeps_the_path_token() -> None:
    fake = LegacyFake()
    d = driver(fake)
    d.login("admin", TEST_LOGIN)
    assert fake.logins == 1 and d.session_active()
    request = fake.sent[0]
    assert request.method == "GET" and request.kind == "login"
    # the login is verified by reading the session's first data page before it is kept
    assert [r.path for r in fake.sent[1:]] == [f"/{fake.TOKEN}/userRpm/StatusRpm.htm"]
    (cookie,) = list(fake.cookies)  # in the jar, scoped to the router: a redirect cannot carry it
    assert cookie.name == "Authorization" and cookie.domain == "192.168.0.1"
    assert (cookie.value or "").startswith("Basic%20") and TEST_LOGIN not in (cookie.value or "")
    assert "Cookie" not in dict(request.headers)
    d.info()
    assert fake.sent[-1].path == f"/{fake.TOKEN}/userRpm/StatusRpm.htm"


def test_legacy_wrong_password_is_one_attempt() -> None:
    fake = LegacyFake(login="another-password")
    d = driver(fake)
    with pytest.raises(NotLoggedInError):
        d.login("admin", TEST_LOGIN)
    assert fake.logins == 1 and not d.session_active()


@pytest.mark.parametrize(
    "answer",
    [
        "<html>login again</html>",
        # a denial page that links back to the index is not a session
        '<html><body>Wrong password. <a href="/userRpm/Index.htm">back</a></body></html>',
        # a script that is commented out is not one that runs
        '<!-- <script>location.href = "/userRpm/Index.htm";</script> -->Wrong password.',
        # a tokenless redirect is only a login if the session then reads a data page
        '<script>location.href = "/userRpm/Index.htm";</script>',
        '<a href="http://192.168.0.1/ABCDEFGHIJKLMNOP/userRpm/Index.htm">Index</a>',
    ],
)
def test_legacy_answer_without_a_session_redirect_is_a_rejection(answer: str) -> None:
    fake = LegacyFake()
    fake.login_answer = answer
    d = driver(fake)
    with pytest.raises(NotLoggedInError):
        d.login("admin", TEST_LOGIN)
    assert not d.session_active() and not list(fake.cookies)  # the credential is not kept


def test_legacy_info_and_status() -> None:
    d = logged_in(LegacyFake())
    info = d.info()
    assert info.model == "TL-WR841N" and info.hardware == "TL-WR841N v9 00000000"
    assert info.firmware == "3.16.9 Build 150310 Rel.52317n"
    assert info.macs == ["02:00:00:00:aa:01", "02:00:00:00:aa:03", "02:00:00:00:aa:02"]
    status = d.status()
    assert status.lan_ip == "192.168.0.1" and status.uptime_s is None
    assert status.wan is not None
    assert (status.wan.ipv4, status.wan.gateway, status.wan.dns) == (
        "192.0.2.10",
        "192.0.2.1",
        ["198.51.100.53"],
    )


def test_legacy_devices_leases_and_reservations(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = types.SimpleNamespace(
        time=lambda: 0.0, strftime=time.strftime, localtime=time.localtime
    )
    monkeypatch.setattr(tp_link, "time", clock)
    d = logged_in(LegacyFake())
    by_mac = {dev.mac: dev for dev in d.devices()}
    assert sorted(by_mac) == ["02:00:00:00:00:10", "02:00:00:00:00:11", "02:00:00:00:00:12"]
    assert by_mac["02:00:00:00:00:10"].interface == "lan"
    assert by_mac["02:00:00:00:00:11"].interface == "wifi"
    assert by_mac["02:00:00:00:00:11"].hostname == "synthetic-phone"
    assert by_mac["02:00:00:00:00:12"].hostname is None  # the router's "none"
    leases = {lease.mac: lease for lease in d.leases()}
    assert leases["02:00:00:00:00:10"].expires == time.strftime(
        "%Y-%m-%dT%H:%M:%S", time.localtime(1 * 3600 + 41 * 60 + 3)
    )
    assert leases["02:00:00:00:00:11"].expires is None  # Permanent
    assert leases["02:00:00:00:00:10"].kind == "reservation"
    assert [(r.mac, r.ip) for r in d.reservations()] == [("02:00:00:00:00:10", "192.168.0.50")]


def test_legacy_pages_are_followed_until_the_last_one() -> None:
    fake = LegacyFake()
    full = (
        'var dhcpList = new Array("02-00-00-00-00-31", "192.168.0.71", 1,'
        ' "02-00-00-00-00-32", "192.168.0.72", 1, 0,0 );\n'
        "var DHCPStaticPara = new Array(1, 3, 2, 3, 2, 0,0 );"
    )
    last = (
        'var dhcpList = new Array("02-00-00-00-00-33", "192.168.0.73", 1, 0,0 );\n'
        "var DHCPStaticPara = new Array(2, 3, 1, 3, 2, 0,0 );"
    )
    fake.pages["FixMapCfgRpm.htm?Page=1"] = full
    fake.pages["FixMapCfgRpm.htm?Page=2"] = last
    ips = [r.ip for r in logged_in(fake).reservations()]
    assert ips == ["192.168.0.71", "192.168.0.72", "192.168.0.73"]


def test_legacy_stations_are_paged_by_the_total() -> None:
    fake = LegacyFake()
    fake.pages["WlanStationRpm.htm?Page=1"] = (
        "var wlanHostPara = new Array(3, 1, 2, 5000, 4, 0,0 );"
        'var hostList = new Array("02-00-00-00-00-41", 8, 0, 1, '
        '"02-00-00-00-00-42", 8, 0, 1, 0,0 );'
    )
    fake.pages["WlanStationRpm.htm?Page=2"] = (
        "var wlanHostPara = new Array(3, 2, 2, 5000, 4, 0,0 );"
        'var hostList = new Array("02-00-00-00-00-43", 8, 0, 1, 0,0 );'
    )
    macs = {d.mac for d in logged_in(fake).devices() if d.interface == "wifi"}
    assert {"02:00:00:00:00:41", "02:00:00:00:00:42", "02:00:00:00:00:43"} <= macs


def test_legacy_session_the_router_dropped_is_replaced_once() -> None:
    fake = LegacyFake()
    d = logged_in(fake)
    d.info()  # the session has answered
    fake.expire_next = True
    assert d.devices()
    assert fake.logins == 2
    fake.expire_next = True
    with pytest.raises(RouterError):
        d.reservations()  # a second drop in one command is not renewed again
    assert fake.logins == 2


def test_a_legacy_login_whose_session_cannot_read_is_not_a_login() -> None:
    fake = LegacyFake()
    fake.expire_next = True  # the router redirects to its login page / refuses the first read
    d = driver(fake)
    with pytest.raises(NotLoggedInError):
        d.login("admin", TEST_LOGIN)
    assert not d.session_active() and not list(fake.cookies) and fake.logins == 1


def test_a_legacy_page_that_is_not_the_data_page_is_not_an_empty_table() -> None:
    fake = LegacyFake()
    d = logged_in(fake)
    fake.pages["FixMapCfgRpm.htm"] = "<html>please log in</html>"  # a 200, but not the page
    with pytest.raises(RouterError):
        d.reservations()
    fake2 = LegacyFake()
    d2 = logged_in(fake2)
    fake2.pages["WlanStationRpm.htm"] = "<html>please log in</html>"
    with pytest.raises(RouterError):
        d2.devices()


def test_legacy_errors_never_carry_the_path_token() -> None:
    class Fails(LegacyFake):
        def send(self, request: HttpRequest) -> str:
            if "FixMapCfgRpm" in request.path:
                raise http_error(500, request.path)
            return super().send(request)

    fake = Fails()
    d = logged_in(fake)
    with pytest.raises(RouterError) as caught:
        d.reservations()
    text = f"{caught.value.what} {caught.value.why}"
    assert "HTTP 500" in text and "/<session>/userRpm/" in text and fake.TOKEN not in text


def test_a_repeated_legacy_reservation_page_ends_the_paging() -> None:
    fake = LegacyFake()
    same = (
        'var dhcpList = new Array("02-00-00-00-00-31", "192.168.0.71", 1,'
        ' "02-00-00-00-00-32", "192.168.0.72", 1, 0,0 );\n'
        "var DHCPStaticPara = new Array(1, 2, 2, 3, 2, 0,0 );"
    )
    for number in range(1, 21):
        fake.pages[f"FixMapCfgRpm.htm?Page={number}"] = same
    rules = logged_in(fake).reservations()
    assert [r.ip for r in rules] == ["192.168.0.71", "192.168.0.72"]
    assert sum("FixMapCfgRpm" in r.path for r in fake.sent) <= 2


def test_the_legacy_cookie_is_matched_for_ip_and_single_label_hosts() -> None:
    import urllib.request
    from http.cookiejar import CookieJar

    for host in ("192.168.0.1", "tplinkwifi", "router.lan"):
        fake = LegacyFake()
        fake.base_url = f"http://{host}"
        fake.cookies = CookieJar()
        d = driver(fake)
        d._seed_legacy_cookie("Basic%20abc")
        request = urllib.request.Request(f"http://{host}/userRpm/StatusRpm.htm")
        fake.cookies.add_cookie_header(request)
        assert request.get_header("Cookie") == "Authorization=Basic%20abc", host


def test_a_page_that_claims_more_rows_than_it_has_is_read_as_far_as_it_goes() -> None:
    fake = LegacyFake()
    fake.pages["AssignedIpAddrListRpm.htm"] = (
        'var DHCPDynList = new Array("a","02-00-00-00-00-51", "192.168.0.81", "00:01:00", 0,0 );'
        "var DHCPDynPara = new Array(1000000000, 4, 0,0 );"
    )
    assert [lease.ip for lease in logged_in(fake).leases() if lease.active] == ["192.168.0.81"]


def test_legacy_logout_and_unsupported_writes() -> None:
    fake = LegacyFake()
    d = logged_in(fake)
    with pytest.raises(UnsupportedError):
        d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None)
    with pytest.raises(UnsupportedError):
        d.plan_unreserve("02:00:00:00:00:10")
    assert d.end_session() is True and fake.logouts == 1
    assert fake.sent[-1].kind == "logout" and fake.sent[-1].path.endswith("/LogoutRpm.htm")
    assert d.end_session() is False


# ── guards ───────────────────────────────────────────────────────────────────
def test_the_fake_keys_are_the_sizes_the_web_ui_uses() -> None:
    assert PWD_N.bit_length() == 1024 and SIGN_N.bit_length() == 512 and PWD_D and SEQ


def test_tp_link_fixtures_are_synthetic() -> None:
    """MACs in any separator style must be 02:00:00:*; addresses documentation/private."""
    mac_re = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f])")
    ip_re = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
    allowed_ip = re.compile(r"^(192\.168\.0\.|192\.0\.2\.|198\.51\.100\.|10\.|0\.0\.0\.0$|255\.)")
    files = [p for p in DIR.rglob("*") if p.is_file()]
    assert len(files) >= 9
    for path in files:
        text = path.read_text(encoding="utf-8")
        for mac in mac_re.findall(text):
            assert mac.lower().replace("-", ":").startswith("02:00:00"), (path, mac)
        for ip in ip_re.findall(text):
            assert allowed_ip.match(ip), (path, ip)


# ── second-round regressions ─────────────────────────────────────────────────
def test_devices_does_not_send_the_password_twice_after_a_failed_login() -> None:
    fake = LuciFake()
    fake.login_http_status = 500
    with pytest.raises(RouterError):
        driver(fake).devices()
    assert fake.logins == 1


def test_a_failed_write_does_not_print_the_session_token() -> None:
    class Fails(LuciFake):
        def send(self, request: HttpRequest) -> str:
            if request.kind == "write":
                raise http_error(500, request.path)
            return super().send(request)

    fake = Fails()
    d = logged_in(fake)
    with pytest.raises(RouterError) as caught:
        execute(d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None), fake)
    assert fake.stok not in f"{caught.value.what} {caught.value.why}"


def test_a_lockout_answer_to_the_signing_form_is_not_taken_for_rsa_only() -> None:
    class Locked(LuciFake):
        def _auth(self, request: HttpRequest) -> str:
            return json.dumps({"success": False, "errorcode": "locked", "data": {"remainTime": 90}})

    fake = Locked()
    with pytest.raises(RouterError):
        driver(fake).login("admin", TEST_LOGIN)
    assert fake.logins == 0


def test_an_address_taken_between_plan_and_send_is_refused() -> None:
    fake = LuciFake()
    d = logged_in(fake)
    plan = d.plan_reserve("02:00:00:00:00:20", "192.168.0.60", None)
    fake.data["admin/dhcps?form=reservation"].append(
        {"mac": "02-00-00-00-00-30", "ip": "192.168.0.60", "comment": "x", "enable": "on"}
    )
    with pytest.raises(UsageError):
        execute(plan, fake)
    assert fake.writes == []


def test_a_legacy_page_that_claims_rows_without_a_list_is_an_error() -> None:
    fake = LegacyFake()
    fake.pages["FixMapCfgRpm.htm"] = "var DHCPStaticPara = new Array(1, 3, 3, 3, 8, 0,0 );"
    with pytest.raises(RouterError):
        logged_in(fake).reservations()


def test_a_table_with_a_hole_is_refused_before_any_index_is_computed() -> None:
    fake = LuciFake()
    fake.data["admin/dhcps?form=reservation"].insert(0, None)
    d = logged_in(fake)
    with pytest.raises(RouterError):
        d.plan_unreserve("02:00:00:00:00:10")


def test_text_from_the_router_is_printable_short_and_token_free() -> None:
    shown = tp_link._shown("bad\x1b[31m code ;stok=abcdef12345 " + "x" * 300)
    assert "\x1b" not in shown and "abcdef12345" not in shown and len(shown) <= 100


def test_a_lockout_without_counters_is_not_taken_for_a_missing_signing_form() -> None:
    class Locked(LuciFake):
        def _auth(self, request: HttpRequest) -> str:
            return json.dumps({"success": False, "errorcode": "Too many attempts, try later"})

    fake = Locked()
    with pytest.raises(RouterError):
        driver(fake).login("admin", TEST_LOGIN)
    assert fake.logins == 0


def test_a_commented_out_redirect_does_not_name_the_session() -> None:
    fake = LegacyFake()
    fake.login_answer = (
        '<!-- <script>location.href = "http://192.168.0.1/ZZZZZZZZZZZZZZZZ/userRpm/Index.htm";'
        "</script> -->" + page("legacy/login_ok.html")
    )
    d = driver(fake)
    d.login("admin", TEST_LOGIN)  # the live script's token is the one used
    assert d.info().model == "TL-WR841N"


def test_a_failed_legacy_client_list_fails_the_poll_instead_of_dropping_wired_clients() -> None:
    class NoClients(LegacyFake):
        def send(self, request: HttpRequest) -> str:
            if "AssignedIpAddrListRpm" in request.path:
                raise http_error(500, request.path)
            return super().send(request)

    with pytest.raises(RouterError):
        logged_in(NoClients()).devices()
