"""Cross-driver probe matrix: every driver's own login / landing page is claimed by that driver
and by no other, and the registry itself is well formed.

``drivers.detect`` is the first probe that answers in registry order, so a probe that is too
loose silently steals another vendor's router. Each driver's tests only show that ITS probe
accepts ITS pages; this file feeds every family's pages to every family's probe.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from asus_fakes import AsusFake
from fakelan import MiNode
from fritz_fakes import FritzFake
from helpers import UbeeFake, UbusFake
from huawei_fakes import HuaweiFake
from keenetic_fakes import KeeneticFake
from mikrotik_fakes import RouterOSFake
from openwrt_fakes import PagesHost, luci_login_required
from tp_link_fakes import LegacyFake, LuciFake

from router_cli import drivers
from router_cli._errors import RouterError
from router_cli.drivers import ALIASES, DRIVERS
from router_cli.http import HttpRequest, Transport

FIXTURES = Path(__file__).parent / "fixtures"

# fixture directory -> the driver it belongs to
OWNER = {
    "asuswrt": "asuswrt",
    "fritzbox": "fritzbox",
    "huawei": "huawei_hg8xxx",
    "keenetic": "keenetic",
    "mikrotik": "mikrotik",
    "miwifi": "miwifi",
    "openwrt": "openwrt",
    "tp_link": "tp_link",
    "ubee": "ubee_evw32c",
}


class Catchall:
    """A host that answers every GET with one document, whatever the path."""

    base_url = "http://192.0.2.1"

    def __init__(self, text: str) -> None:
        self.text = text

    def get(self, path: str) -> str:
        return self.text

    def send(self, request: object) -> str:  # a probe never sends
        raise AssertionError("a probe must be GET-only")


# (driver that must claim it, label, a host serving that family's own pages). Fakes are the
# family's own test doubles: what they answer to `/` and to the probe paths is the family's
# login/landing document.
FAMILIES: list[tuple[str, str, Callable[[], Transport]]] = [
    ("ubee_evw32c", "ubee", lambda: UbeeFake()),
    ("miwifi", "xiaomi", lambda: MiNode("192.0.2.20", "02:00:00:00:00:20")),
    ("huawei_hg8xxx", "huawei", lambda: HuaweiFake()),
    ("openwrt", "openwrt", lambda: UbusFake({})),
    (
        "openwrt",
        "openwrt minimal theme",
        lambda: PagesHost(
            {
                "/": "<html><body>Loading...</body></html>",
                "/cgi-bin/luci/": (FIXTURES / "openwrt" / "luci_login_minimal.html").read_text(),
            }
        ),
    ),
    (
        "openwrt",
        "openwrt login challenge",
        lambda: PagesHost(
            {"/": "<html><body>Loading...</body></html>", "/cgi-bin/luci/": luci_login_required()}
        ),
    ),
    ("tp_link", "tp-link modern", lambda: LuciFake()),
    ("tp_link", "tp-link legacy", lambda: LegacyFake()),
    ("mikrotik", "mikrotik", lambda: RouterOSFake()),
    ("keenetic", "keenetic", lambda: KeeneticFake()),
    ("asuswrt", "asuswrt v2", lambda: AsusFake(flow="v2")),
    ("asuswrt", "asuswrt legacy", lambda: AsusFake(flow="legacy")),
    ("fritzbox", "fritzbox", lambda: FritzFake()),
]


class GetOnly:
    """A family's host that fails the test if a probe sends anything but a GET: a probe that
    answers one way on a login challenge and then POSTs would otherwise pass unseen."""

    def __init__(self, inner: Transport) -> None:
        self._inner = inner
        self.base_url = inner.base_url

    def get(self, path: str) -> str:
        return self._inner.get(path)

    def send(self, request: HttpRequest) -> str:
        raise AssertionError(f"a probe must be GET-only, sent {request.method} {request.path}")


def claims(host: Transport) -> list[str]:
    """Every driver whose own probe returns a model for this host (no ordering involved)."""
    found = []
    for name, cls in DRIVERS.items():
        try:
            model = cls.probe(host)
        except RouterError:
            model = None
        if model:
            found.append(name)
    return found


def test_the_matrix_covers_every_registered_driver() -> None:
    assert {owner for owner, _, _ in FAMILIES} == set(DRIVERS)
    assert set(OWNER.values()) == set(DRIVERS)


@pytest.mark.parametrize(("owner", "label", "make"), FAMILIES, ids=[f[1] for f in FAMILIES])
def test_a_familys_own_host_is_claimed_by_that_driver_only(
    owner: str, label: str, make: Callable[[], Transport]
) -> None:
    assert claims(GetOnly(make())) == [owner], label
    found = drivers.detect(GetOnly(make()))
    assert found is not None and found[0] == owner, label


# The documents a probe is allowed to claim as "the landing page of this family". Every other
# fixture must not be claimed by ANY probe except (at most) its own family's.
LANDING = {
    "asuswrt/Main_Login_legacy.asp": "asuswrt",
    "asuswrt/Main_Login_v2.asp": "asuswrt",
    "fritzbox/jason_boxinfo.xml": "fritzbox",
    "huawei/login.asp": "huawei_hg8xxx",
    "mikrotik/index.html": "mikrotik",
    "miwifi/mesh/child_ap/xqsystem_init_info.json": "miwifi",
    "miwifi/mesh/root_ap/xqsystem_init_info.json": "miwifi",
    "miwifi/mesh/router_mode/xqsystem_init_info.json": "miwifi",
    "openwrt/luci_login_minimal.html": "openwrt",
    "tp_link/index.html": "tp_link",
    "tp_link/legacy/root.html": "tp_link",
    "ubee/RootDevice.xml": "ubee_evw32c",
}
FIXTURE_FILES = sorted(p for p in FIXTURES.rglob("*") if p.is_file())


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.relative_to(FIXTURES).as_posix())
def test_no_probe_claims_another_familys_fixture(path: Path) -> None:
    relative = path.relative_to(FIXTURES).as_posix()
    own = OWNER[path.relative_to(FIXTURES).parts[0]]
    host = Catchall(path.read_text(encoding="utf-8", errors="replace"))
    got = claims(host)
    if relative in LANDING:
        assert got == [LANDING[relative]], relative
    else:
        assert set(got) <= {own}, f"{relative} is claimed by {got}"


def test_every_landing_fixture_exists() -> None:
    assert {p.relative_to(FIXTURES).as_posix() for p in FIXTURE_FILES} >= set(LANDING)


# ── the registry ────────────────────────────────────────────────────────────
def test_openwrt_is_probed_last_because_its_probe_is_the_loosest() -> None:
    assert list(DRIVERS)[-1] == "openwrt"


def test_registry_keys_are_the_drivers_names() -> None:
    assert all(key == cls.name for key, cls in DRIVERS.items())


def test_no_alias_shadows_a_driver_or_names_an_unknown_one() -> None:
    # (an alias written twice in the ALIASES literal is ruff's F601, so it cannot land)
    assert not set(ALIASES) & set(DRIVERS)  # an alias never hides a driver's own name
    assert set(ALIASES.values()) <= set(DRIVERS)


def test_every_alias_resolves_to_its_driver() -> None:
    for alias, name in ALIASES.items():
        assert drivers.get(alias) is DRIVERS[name]
        assert drivers.get(alias.upper()) is DRIVERS[name]
