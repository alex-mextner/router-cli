"""Review follow-ups of the core identity / diagnose / inventory slice, each pinned by a failure
the old code had:

- a stored login is sent only to a box ``drivers.detect`` names as the stored driver (OpenWrt's own
  probe is a loose LuCI match that a same-MAC firmware swap still satisfies), and a renewed
  session is not sent to another box that took the address;
- a pinned endpoint's HTTP error reply counts as an answer; ports are validated (non-ASCII
  digits, bracketed IPv6); candidate probes use the stored endpoint; a heal does not override
  an ambiguity verdict reached meanwhile;
- a FRITZ!Box login without a user name is incomplete, not "already stored" / "failing";
- ``leases --reserved`` without the dynamic table; MAC-shaped names; router-reported MACs.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import pytest
from fakelan import FakeLan, MiNode
from helpers import UbusFake

from router_cli import addresses, cli, credentials
from router_cli._errors import RouterError
from router_cli.commands import diagnose, discover
from router_cli.diagnostics.facts import Contributed, Facts
from router_cli.drivers.base import Capability
from router_cli.http import HttpRequest, check_path
from router_cli.models import Lease, Reservation

MAC = "02:00:00:00:01:01"
IP = "192.168.0.1"


class XiaomiWithLuci:
    """A page that carries LuCI's URLs AND answers Xiaomi's ``init_info``: ``detect`` says
    miwifi, OpenWrt's own probe says openwrt. Records every request that is not a plain GET."""

    def __init__(self) -> None:
        self.base_url = f"http://{IP}"
        self.sent: list[HttpRequest] = []

    def get(self, path: str) -> str:
        check_path(path)
        if path == "/":
            return '<link href="/luci-static/bootstrap/cascade.css">'
        if path.endswith("xqsystem/init_info"):
            return json.dumps({"model": "xiaomi.router.synth", "displayName": "Synth"})
        raise RouterError(what=f"GET {path} answered HTTP 404", why="Not Found", how="")

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        return "{}"


@pytest.fixture
def swapped(fakelan: FakeLan) -> XiaomiWithLuci:
    """A stored OpenWrt login whose MAC now answers with the dual-match firmware."""
    box = XiaomiWithLuci()
    fakelan.add(IP, MAC, box)
    fakelan.gateway_ip = IP
    credentials.store(MAC, "openwrt", "root", "stored-secret")
    return box


def _facts() -> Facts:
    now = datetime(2026, 12, 20, 12, 0)
    return Facts(now=now, since=now - timedelta(days=1), active=True, gateway=IP)


def test_diagnose_sends_no_stored_password_to_a_box_that_detection_names_as_another_family(
    swapped: XiaomiWithLuci,
) -> None:
    contributed = Contributed()
    status = diagnose._read_devices(_facts(), contributed, login=True)
    assert swapped.sent == []
    assert status.status == "degraded"
    assert "miwifi" in status.detail
    assert contributed.devices == []


@pytest.mark.parametrize("command", ["status", "uptime", "devices", "leases"])
def test_a_command_sends_no_stored_password_to_a_box_that_detection_names_as_another_family(
    swapped: XiaomiWithLuci, command: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main([command]) == 10
    err = capsys.readouterr().err
    assert swapped.sent == []
    assert "miwifi" in err and "stored-secret" not in err


def test_the_stored_password_still_goes_to_a_box_detection_confirms(fakelan: FakeLan) -> None:
    fake = UbusFake({("system", "board"): lambda a: {"model": "Synth", "release": {}}})
    fake.base_url = f"http://{IP}"
    fakelan.add(IP, MAC, fake)
    fakelan.gateway_ip = IP
    credentials.store(MAC, "openwrt", "root", "secret")
    diagnose._read_devices(_facts(), Contributed(), login=True)
    assert any(obj == "session" for obj, _m, _a in fake.calls)


def test_a_mesh_collect_sends_no_stored_password_to_a_node_that_is_not_xiaomi(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stored miwifi login is hashed with the node's nonce, but the hash is still derived
    from the password: it goes only where detection says miwifi."""
    node = MiNode(IP, MAC, password="stored-secret")
    xiaomi_get = node.get

    def get(path: str) -> str:  # LuCI's URLs, and an init_info that is not a Xiaomi's
        if path.endswith("init_info"):
            return json.dumps({"model": "other.firmware", "newEncryptMode": 1})
        return xiaomi_get(path) if "stok" in path else '<link href="/luci-static/x.css">'

    node.get = get  # type: ignore[method-assign]
    fakelan.add(IP, MAC, node)
    credentials.store(MAC, "miwifi", "admin", "stored-secret")
    addresses.remember(MAC, IP, "host")
    monkeypatch.setattr(discover, "HttpTransport", lambda base, **kw: node)
    status, clients, _nodes = discover._collect_miwifi(known_nodes=[])
    assert node.logins == 0
    assert clients == [] and status.startswith("error")


# ── a pinned endpoint that answered (even with an HTTP error) is not "down" ────
class _Scripted:
    base_url = "https://192.168.0.1:8443"

    def __init__(self, *script: Exception | str) -> None:
        self.script = list(script)

    def get(self, path: str) -> str:
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step

    send = get


def test_an_http_error_reply_from_a_pinned_endpoint_counts_as_an_answer() -> None:
    from router_cli._errors import NetworkError
    from router_cli.commands import _common

    transport = _Scripted(
        RouterError(what="GET / answered HTTP 403", why="Forbidden", how=""),
        NetworkError(what="could not reach the page", why="reset by peer", how=""),
    )
    _common._guard_first_contact(transport, transport.base_url)
    with pytest.raises(RouterError):
        transport.get("/")  # the endpoint answered: it is up
    with pytest.raises(NetworkError) as raised:
        transport.get("/next")
    assert "fall back" not in (raised.value.why or "")  # an ordinary failure, not the refusal
    assert raised.value.what == "could not reach the page"


@pytest.mark.parametrize(
    "host", ["192.168.0.1:\u00b2", "192.168.0.1:\u0663\u0663", "[::1]:99999", "[::1]:0"]
)
def test_a_port_that_is_not_a_port_is_a_usage_error_not_a_crash(
    host: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["status", "--host", host]) == 2
    assert "invalid port" in capsys.readouterr().err


def test_a_valid_bracketed_ipv6_port_is_accepted() -> None:
    from router_cli import routers

    assert routers._given_port("http://[::1]:8080") == 8080
    assert routers._given_port("[::1]") == 0 and routers._given_port("::1") == 0


def test_a_candidate_probe_asks_the_endpoint_the_stored_login_was_made_on(
    fakelan: FakeLan,
) -> None:
    from huawei_fakes import HuaweiFake

    from router_cli import routers

    https = f"https://{IP}:8443"
    fake = HuaweiFake()
    fake.base_url = https
    fakelan.add(IP, MAC, fake)
    credentials.store(MAC, "huawei_hg8xxx", "root", "pw", scheme="https", port=8443)
    addresses.remember(MAC, IP, "host")
    found = routers.candidates()
    assert [c.driver for c in found] == ["huawei_hg8xxx"] and found[0].found is not None
    assert fakelan.bases and set(fakelan.bases) == {https}  # not one plain-http probe


def test_an_ambiguity_verdict_reached_during_a_heal_is_not_overridden_by_its_stale_probe(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The heal probed before another process judged the entry ambiguous (more than one box
    held the address): a verdict applied after that must not bind the password."""
    from router_cli import credentials_legacy

    old = "192.168.0.97"
    path = credentials.path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"routers": {old: {"driver": "miwifi", "password": "one"}}}))
    path.chmod(0o600)
    credentials.load_file()  # migration: pending, the address is silent
    mac = "02:00:00:00:09:97"
    fakelan.add(old, mac, MiNode(old, mac))  # it answers now: the probe says "bound"
    real = credentials_legacy._inspect

    def slow(host: str, saved: str) -> tuple[str, str, tuple[str, str] | None, str]:
        answer = real(host, saved)
        with credentials.locked():  # another process rules the entry ambiguous meanwhile
            data = credentials.load_file()
            data["pending"][old]["ambiguous"] = True
            credentials.save_file(data)
        return answer

    monkeypatch.setattr(credentials_legacy, "_inspect", slow)
    credentials_legacy.heal()
    data = credentials.load_file()
    assert data["routers"] == {} and data["pending"][old]["ambiguous"] is True


# ── a FRITZ!Box login stored without a user name is incomplete, not "already stored" ─────
FRITZ_MAC = "02:00:00:00:0f:0f"


@pytest.fixture
def nameless(fakelan: FakeLan) -> object:
    from fritz_fakes import FritzFake

    fake = FritzFake()
    fakelan.add(IP, FRITZ_MAC, fake)
    fakelan.gateway_ip = IP
    credentials.store(FRITZ_MAC, "fritzbox", "", "secret")  # no user name: FRITZ!OS needs one
    return fake


def test_login_with_a_user_completes_a_login_stored_without_one(
    nameless: object, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "secret")
    assert cli.main(["login", "--host", IP, "--user", "tester", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "stored" and data["verified"] is True
    saved = credentials.entry(FRITZ_MAC)
    assert saved is not None and saved.username == "tester"


def test_login_check_does_not_call_a_login_that_was_never_sent_failing(
    nameless: object, capsys: pytest.CaptureFixture[str]
) -> None:
    from fritz_fakes import FritzFake

    assert isinstance(nameless, FritzFake)
    assert cli.main(["login", "--list", "--check", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)["routers"]
    assert row["login"].startswith("incomplete") and "user name" in row["login"]
    assert nameless.sent == [] and nameless.rejected_auths == 0  # nothing was sent
    assert cli.main(["login", "--list", "--json"]) == 0  # without --check too
    (row,) = json.loads(capsys.readouterr().out)["routers"]
    assert row["login"].startswith("incomplete")


# ── `leases --reserved` does not need the dynamic lease table ──────────────────
class _LeaseStub:
    """A driver whose lease table is unreadable but whose reservation table is fine."""

    name = "stub"
    capabilities = frozenset({Capability.LEASES, Capability.RESERVE})

    def __init__(self, leases_fail: bool, reservations_fail: bool = False) -> None:
        self.leases_fail, self.reservations_fail = leases_fail, reservations_fail

    def supports(self, capability: Capability) -> bool:
        return capability in self.capabilities

    def require(self, capability: Capability, feature: str | None = None) -> None:
        assert self.supports(capability)

    def leases(self) -> list[Lease]:
        if self.leases_fail:
            raise RouterError(what="the bindings endpoint answered HTTP 500", why="", how="")
        return [
            Lease("02:00:00:00:00:0a", "192.168.0.20", "pinned", kind="reservation"),
            Lease("02:00:00:00:00:0b", "192.168.0.21", "phone", kind="dynamic"),
        ]

    def reservations(self) -> list[Reservation]:
        if self.reservations_fail:
            raise RouterError(what="the static table is unreadable", why="", how="")
        return [Reservation("02:00:00:00:00:0a", "192.168.0.20", "pinned")]


def test_reserved_still_lists_the_reservations_when_the_dynamic_leases_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from router_cli.commands import leases as leases_command

    monkeypatch.setattr(leases_command.C, "open_driver", lambda args: _LeaseStub(leases_fail=True))
    assert cli.main(["leases", "--reserved", "--json"]) == 0
    captured = capsys.readouterr()
    (row,) = json.loads(captured.out)
    assert (row["mac"], row["ip"], row["kind"]) == (
        "02:00:00:00:00:0a",
        "192.168.0.20",
        "reservation",
    )
    assert "lease table could not be read" in captured.err
    assert cli.main(["leases", "--json"]) == 10  # the full list needs the table it cannot read


def test_reserved_filters_a_readable_lease_table_as_before(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from router_cli.commands import leases as leases_command

    monkeypatch.setattr(leases_command.C, "open_driver", lambda args: _LeaseStub(leases_fail=False))
    assert cli.main(["leases", "--reserved", "--json"]) == 0
    assert [r["hostname"] for r in json.loads(capsys.readouterr().out)] == ["pinned"]


# ── a MAC-shaped name never becomes a router's name ──────────────────────────
def test_a_mac_shaped_name_already_on_a_stored_router_is_not_kept_on_a_relogin(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    from huawei_fakes import HuaweiFake

    victim = "02:00:00:00:99:99"  # another box's MAC, once taken from an SSID or a hostname
    fakelan.add(IP, MAC, HuaweiFake())
    credentials.store(MAC, "huawei_hg8xxx", "root", "old", name=victim)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "secret")
    assert cli.main(["login", "--host", IP, "--refresh", "--json"]) == 0
    saved = credentials.entry(MAC)
    assert saved is not None and saved.name and saved.name != victim


def test_an_explicit_mac_as_the_name_is_a_usage_error(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--host", IP, "--name", "02:00:00:00:99:99"]) == 2
    assert "is a MAC address" in capsys.readouterr().err


# ── a renewed session is not sent to another box that took the address ─────────
def test_a_session_renewal_does_not_send_the_stored_password_to_a_box_that_took_the_address(
    fakelan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    intruder = "02:00:00:00:0f:99"
    fake = UbusFake({})
    fake.base_url = f"http://{IP}"

    def board(args: dict[str, object]) -> object:
        fake.session = "expired"  # the router drops the session after this answer ...
        fakelan.take_over(IP, intruder, fake)  # ... and another box takes the address
        return {"model": "Synth", "release": {}}

    fake.handlers[("system", "board")] = board
    fakelan.add(IP, MAC, fake)
    fakelan.gateway_ip = IP
    credentials.store(MAC, "openwrt", "root", "secret")
    assert cli.main(["status"]) == 5
    err = capsys.readouterr().err
    assert intruder in err and "no longer answers as the router this login belongs to" in err
    logins = [c for c in fake.calls if c[:2] == ("session", "login")]
    assert len(logins) == 1  # the first, to the router; the renewal was never sent


def test_a_session_renewal_at_the_same_box_goes_on(fakelan: FakeLan) -> None:
    fake = UbusFake({("system", "board"): lambda a: {"model": "Synth", "release": {}}})
    fake.base_url = f"http://{IP}"
    first = fake.handlers[("system", "board")]

    def board(args: dict[str, object]) -> object:
        fake.session = "expired"
        return first(args)

    fake.handlers[("system", "board")] = board
    fakelan.add(IP, MAC, fake)
    fakelan.gateway_ip = IP
    credentials.store(MAC, "openwrt", "root", "secret")
    assert cli.main(["status"]) in (0, 10)  # whatever the status page says, the renewal was asked
    assert len([c for c in fake.calls if c[:2] == ("session", "login")]) >= 2


def _opened_openwrt(fakelan: FakeLan) -> tuple[Any, UbusFake]:
    from router_cli.commands import _common as C

    fake = UbusFake({})
    fake.base_url = f"http://{IP}"
    fakelan.add(IP, MAC, fake)
    fakelan.gateway_ip = IP
    credentials.store(MAC, "openwrt", "root", "secret")
    parser = C.parser("status", "")
    C.add_router_args(parser)
    driver = C.open_driver(parser.parse_args([]))
    assert driver.credentials is not None
    return driver, fake


def test_every_later_handout_of_the_stored_password_re_checks_the_box(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A driver may fetch the password for a renewal that is not a login request (a credential
    cookie on a read): a same-model box that took the address meanwhile must not get it."""
    from router_cli._errors import MissingTargetError
    from router_cli.commands import _common as C

    monkeypatch.setattr(C, "CONFIRMED_FOR_S", 0.0)  # every handout looks again
    intruder = "02:00:00:00:0f:98"
    driver, fake = _opened_openwrt(fakelan)
    assert driver.credentials() == ("root", "secret")  # the first: the router was just found
    assert driver.credentials() == ("root", "secret")  # the same box still answers
    fakelan.take_over(IP, intruder, fake)
    with pytest.raises(MissingTargetError) as err:
        driver.credentials()
    assert intruder in err.value.what
    C.end_sessions()


def test_handouts_in_quick_succession_share_one_look_at_the_lan(fakelan: FakeLan) -> None:
    """A FRITZ!Box signs every request, so its driver asks for the credentials on every action:
    that must not probe the LAN every time."""
    from router_cli.commands import _common as C

    driver, _ = _opened_openwrt(fakelan)
    before = fakelan.count("mac_at")
    for _ in range(20):
        assert driver.credentials() == ("root", "secret")
    assert fakelan.count("mac_at") - before <= 1
    C.end_sessions()


def test_a_login_request_always_looks_at_the_lan_itself(fakelan: FakeLan) -> None:
    """The cached look is for handouts; a login (which may be several requests) is never
    sent on the strength of a look made a moment ago."""
    from router_cli.commands._common import _StillTheRouter

    fakelan.add(IP, MAC, UbusFake({}))
    still = _StillTheRouter(IP, (MAC,))
    before = fakelan.count("mac_at")
    still.confirm()
    still.confirm()  # a handout in the window: no second look
    assert fakelan.count("mac_at") - before == 1
    still.confirm(fresh=True)  # a login request: looks again
    assert fakelan.count("mac_at") - before == 2
