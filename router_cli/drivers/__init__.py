"""drivers — the registry of router families, and model detection.

Adding a router family is one module here that subclasses :class:`base.BaseDriver`, plus one
line in ``DRIVERS``. ``detect`` asks each driver's ``probe`` in order (GET-only, no login)
and returns the first that recognises the host. The order IS the precedence: a probe must be
specific enough never to claim another family's page, and the loosest probe goes last.
"""

from __future__ import annotations

from .._errors import NetworkError, RouterCliError, unknown_item
from ..http import HttpRequest, Transport
from .asuswrt import AsusWRT
from .base import BaseDriver, Capability
from .fritzbox import FritzBox
from .huawei_hg8xxx import HuaweiHG8xxx
from .keenetic import Keenetic
from .mikrotik import MikroTik
from .miwifi import MiWiFi
from .openwrt import OpenWrt
from .tp_link import TpLink
from .ubee_evw32c import UbeeEVW32C

DRIVERS: dict[str, type[BaseDriver]] = {
    UbeeEVW32C.name: UbeeEVW32C,
    # before OpenWrt: Xiaomi firmware is LuCI too, and its init_info probe is specific
    MiWiFi.name: MiWiFi,
    # before OpenWrt, whose probe is a loose LuCI match on "/": the Huawei login page is not
    # LuCI, and its probe wants the ONT login form plus a Huawei ProductName or its assets
    HuaweiHG8xxx.name: HuaweiHG8xxx,
    # before OpenWrt: its probe is a loose LuCI match; TP-Link's needs the web UI's own script
    # names or /userRpm paths, which no other family's page carries
    TpLink.name: TpLink,
    # RouterOS answers `/` with its own WebFig page, not LuCI: no overlap, but still before
    # OpenWrt's loose match
    MikroTik.name: MikroTik,
    # before OpenWrt: its probe is one GET /auth that only a Keenetic answers with X-NDM-Realm
    Keenetic.name: Keenetic,
    # before OpenWrt too: its probe wants the ASUSWRT login form's own field names, which no
    # LuCI or other vendor page carries
    AsusWRT.name: AsusWRT,
    # before OpenWrt too: its probe is one specific document, /jason_boxinfo.xml (FRITZ!OS only)
    FritzBox.name: FritzBox,
    # LAST: its probe (`cgi-bin/luci` / `luci-static` anywhere on `/`) is the loosest, and
    # LuCI-derived firmware other than OpenWrt carries those words too: every specific probe
    # above must get its turn before this one can claim the host
    OpenWrt.name: OpenWrt,
}

ALIASES: dict[str, str] = {
    "ubee": "ubee_evw32c",
    "ubee-evw32c": "ubee_evw32c",
    "evw32c": "ubee_evw32c",
    "evw32c-0n": "ubee_evw32c",
    "evw32c-0s": "ubee_evw32c",
    "luci": "openwrt",
    "xiaomi": "miwifi",
    "huawei": "huawei_hg8xxx",
    "hg8xxx": "huawei_hg8xxx",
    "hg8145": "huawei_hg8xxx",
    "hg8145x6": "huawei_hg8xxx",
    "hg8145v5": "huawei_hg8xxx",
    "hg8245": "huawei_hg8xxx",
    "echolife": "huawei_hg8xxx",
    "tplink": "tp_link",
    "tp-link": "tp_link",
    "archer": "tp_link",
    "routeros": "mikrotik",
    "ros": "mikrotik",
    "mikrotik-routeros": "mikrotik",
    "zyxel": "keenetic",
    "zyxel-keenetic": "keenetic",
    "ndms": "keenetic",
    "netcraze": "keenetic",
    "asus": "asuswrt",
    "merlin": "asuswrt",
    "asuswrt-merlin": "asuswrt",
    "fritz": "fritzbox",
    "fritz-box": "fritzbox",
    "fritz!box": "fritzbox",
    "avm": "fritzbox",
}


def get(name: str) -> type[BaseDriver]:
    key = ALIASES.get(name.lower(), name.lower())
    if key not in DRIVERS:
        raise unknown_item("driver", name, list(DRIVERS))
    return DRIVERS[key]


def label_of(vendor: str, model: str = "") -> str:
    """``"<vendor> <model>"`` with the vendor named once (a model that already carries it, like
    "Xiaomi Mesh System", is not prefixed again)."""
    if not vendor or vendor.casefold() in model.casefold():
        return model or vendor
    return f"{vendor} {model}".strip()


def describe(name: str, model: str = "") -> str:
    """:func:`label_of` for the vendor of a driver family."""
    return label_of(get(name).vendor, model)


class _OneGetPerPage:
    """The transport of one ``detect`` round: probes that ask for the same page (the login
    page ``/``, for one) share a single GET. Some gateways hang when their web server is
    polled often, so a host is asked once, not once per driver. Failures are remembered too."""

    def __init__(self, inner: Transport) -> None:
        self._inner = inner
        self.base_url = inner.base_url
        self._answers: dict[str, str | RouterCliError] = {}

    def get(self, path: str) -> str:
        if path not in self._answers:
            try:
                self._answers[path] = self._inner.get(path)
            except RouterCliError as exc:
                self._answers[path] = exc
            self.base_url = self._inner.base_url
        answer = self._answers[path]
        if isinstance(answer, RouterCliError):
            raise answer
        return answer

    def send(self, request: HttpRequest) -> str:
        return self._inner.send(request)


def detect(transport: Transport) -> tuple[str, str] | None:
    """(driver name, model) for the first driver that recognises the host, else None."""
    probing = _OneGetPerPage(transport)
    for name, cls in DRIVERS.items():
        try:
            model = cls.probe(probing)
        except NetworkError:
            raise  # an unreachable host is not "an unknown router"
        except RouterCliError:
            model = None
        if model:
            return name, model
    return None


__all__ = [
    "ALIASES",
    "DRIVERS",
    "BaseDriver",
    "Capability",
    "describe",
    "detect",
    "get",
    "label_of",
]
