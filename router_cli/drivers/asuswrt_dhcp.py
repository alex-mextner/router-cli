"""asuswrt_dhcp — the static DHCP list of an ASUSWRT router (``dhcp_staticlist``) as data:
parsing, rendering in the layout each row was read in, the checks a reservation must pass and the
Advanced_DHCP form fill. Pure functions, no I/O; used by ``asuswrt``."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .. import htmlform
from .._errors import RouterError, UsageError
from ..models import is_ipv4, normalize_mac
from .asuswrt_values import decode, mac_or_none

_HOSTNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
MAX_STATIC_COLUMNS = 4  # MAC, IP, DNS, host name
# What the Advanced_DHCP form carries besides the list; a write without them is not that form.
FORM_FACTS = ("lan_ipaddr", "lan_netmask")
STATIC_KEYS = (
    "dhcp_staticlist",
    "dhcp_static_x",
    "dhcp_hostnames",
    "lan_ipaddr",
    "lan_netmask",
)


@dataclass
class StaticEntry:
    mac: str
    ip: str
    dns: str = ""
    hostname: str = ""
    columns: int = 2


@dataclass
class StaticState:
    entries: list[StaticEntry]
    enabled: bool | None  # None: dhcp_static_x is neither 0 nor 1
    wide: bool  # entries carry dns + hostname columns (current firmware)
    facts: dict[str, str]
    raw: str  # dhcp_staticlist as read
    page: str  # the Advanced_DHCP page the write form comes from ("" for a read)


def parse_static_list(raw: str, hostnames: str = "") -> list[StaticEntry]:
    """``dhcp_staticlist``: ``<MAC>IP`` entries, current firmware ``<MAC>IP>DNS>HOSTNAME``;
    older firmware keeps the names apart in ``dhcp_hostnames`` (``<MAC>name``)."""
    names: dict[str, str] = {}
    for item in decode(hostnames).split("<"):
        mac, _, name = item.partition(">")
        if mac_or_none(mac):
            names[normalize_mac(mac)] = name
    entries: list[StaticEntry] = []
    for item in decode(raw).split("<"):
        cols = item.split(">")
        if len(cols) < 2:
            continue
        found = mac_or_none(cols[0])
        if found is None or not is_ipv4(cols[1]):
            continue
        entries.append(
            StaticEntry(
                mac=found,
                ip=cols[1].strip(),
                dns=cols[2].strip() if len(cols) > 2 else "",
                hostname=cols[3].strip() if len(cols) > 3 else names.get(found, ""),
                columns=len(cols),
            )
        )
    return entries


def list_problems(raw_list: str, entries: list[StaticEntry]) -> list[str]:
    """What makes a ``dhcp_staticlist`` value not safely readable as a whole: a row that does
    not parse, or columns this driver would drop (empty: it is complete and lossless)."""
    rows = [r for r in decode(raw_list).split("<") if r.strip()]
    problems = []
    if len(rows) != len(entries):
        problems.append(f"{len(rows) - len(entries)} of {len(rows)} list rows are unreadable")
    if any(e.columns > MAX_STATIC_COLUMNS for e in entries):
        problems.append(f"rows have more than {MAX_STATIC_COLUMNS} columns")
    return problems


def write_problems(facts: dict[str, str], raw_list: str, entries: list[StaticEntry]) -> list[str]:
    """What makes the live list unsafe to rewrite (empty: it is complete and lossless)."""
    problems = list_problems(raw_list, entries)
    if facts["dhcp_static_x"] not in ("0", "1"):
        problems.append(f"dhcp_static_x is {facts['dhcp_static_x']!r}, not 0 or 1")
    return problems + [f"no {k}" for k in FORM_FACTS if not facts[k]]


def enabled_flag(value: str) -> bool | None:
    """``dhcp_static_x``: True / False for the two values the firmware writes, None for
    anything else (unknown is not "off")."""
    return {"1": True, "0": False}.get(value)


def check_reservation_request(mac: str, name: str | None) -> None:
    if mac == "00:00:00:00:00:00":
        raise UsageError(
            what="00:00:00:00:00:00 cannot be reserved",
            why="the router does not keep an all-zero MAC in its list",
            how="give the client's real MAC",
        )
    if name is not None and not _HOSTNAME_RE.fullmatch(name):
        raise UsageError(
            what=f"{name!r} is not a usable reservation name",
            why="the router keeps it as a host name: letters, digits, - and _, up to 32",
            how="pick a shorter plain name",
        )


def check_reservation_address(state: StaticState, mac: str, ip: str) -> None:
    """The address must be a host address of the router's LAN, not the router's own, and not
    reserved for another MAC: what the web UI's own form check enforces."""
    lan, mask = state.facts["lan_ipaddr"], state.facts["lan_netmask"]
    try:
        net = ipaddress.ip_network(f"{lan}/{mask}", strict=False)
    except ValueError as exc:
        raise RouterError(
            what="the ASUS router's LAN address is unreadable",
            why=f"lan_ipaddr={lan!r} lan_netmask={mask!r}",
            how="report the firmware (`router detect --json`)",
        ) from exc
    address = ipaddress.IPv4Address(ip)
    if address not in net or address in (net.network_address, net.broadcast_address):
        raise UsageError(
            what=f"{ip} is not a host address of the router's LAN {net}",
            why="a reservation must sit in the LAN the router serves",
            how=f"choose an address inside {net}",
        )
    if ip == lan:
        raise UsageError(
            what=f"{ip} is the router's own address",
            why="it cannot be reserved for a client",
            how="choose another address",
        )
    clash = next((e for e in state.entries if e.ip == ip and e.mac != mac), None)
    if clash:
        raise UsageError(
            what=f"{ip} is already reserved for {clash.mac}",
            why="the router rejects two reservations for one address",
            how="free it first (`router unreserve`) or choose another address",
        )


def reserved_row(
    state: StaticState, mac: str, ip: str, name: str | None, old: StaticEntry | None
) -> tuple[StaticEntry, tuple[str, ...]]:
    """The row for the reservation and the notes about what the router will not keep."""
    hostname = name if name is not None else (old.hostname if old else "")
    extra: tuple[str, ...] = ()
    if not state.wide:
        if name:
            extra = ("this firmware's static list has no name column: the name is not stored",)
        hostname = ""
    columns = 4 if state.wide else 2
    if old is not None and not (name and state.wide):
        columns = old.columns  # an update keeps the row's own layout unless a name is added
    row = StaticEntry(
        mac=mac, ip=ip, dns=old.dns if old else "", hostname=hostname, columns=columns
    )
    return row, extra


def _planned(static_list: str, enable: bool) -> dict[str, str]:
    return {
        "dhcp_staticlist": static_list,
        "dhcp_static_x": "1" if enable else "0",
        "action_script": "restart_dnsmasq",
        "action_wait": "5",
    }


def fill_form(form: htmlform.Form, static_list: str, enable: bool) -> None:
    """What the Advanced_DHCP page's own script sets before it submits."""
    planned = _planned(static_list, enable)
    form.set("dhcp_staticlist", planned["dhcp_staticlist"])
    form.check("dhcp_static_x", True, value=planned["dhcp_static_x"])
    form.set("action_script", planned["action_script"])
    form.set("action_wait", planned["action_wait"])


def uncarried_fields(
    fields: tuple[tuple[str, str], ...], static_list: str, enable: bool
) -> list[str]:
    """The planned fields the filled form would not submit exactly once with the planned value
    (a control the page renders disabled is dropped, as in a browser)."""
    return [
        name
        for name, value in _planned(static_list, enable).items()
        if [v for k, v in fields if k == name] != [value]
    ]


def render_static_list(entries: list[StaticEntry]) -> str:
    """Each row in the shape it was read in (an untouched row never changes layout)."""
    out = []
    for e in entries:
        head = f"<{e.mac.upper()}>{e.ip}"
        if e.columns <= 2:
            out.append(head)
        elif e.columns == 3:
            out.append(f"{head}>{e.dns}")
        else:
            out.append(f"{head}>{e.dns}>{e.hostname}")
    return "".join(out)
