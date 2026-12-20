"""routers — which routers router-cli knows, how to name one, and where it is now.

A ROUTER is a MAC identity (``credentials.Entry``: its primary MAC, every other MAC it
reports, a name, the driver and the login) possibly joined with what the inventory and netprint
know about the same box (matched by any MAC). No address belongs to it: :func:`locate` finds
it by MAC (``router_cli.addresses``) every time it is needed.

SELECTORS (:func:`select`, :func:`resolve`) — what a user types where a command wants "a
router": an IPv4 address, a MAC in any spelling (any of the router's MACs), a name (exact,
then a unique prefix, then a unique substring), a driver name or alias, a model. The first
kind that matches decides; more than one match is an error that lists the candidates, never
a guess.

CANDIDATES (:func:`candidates`) — what ``router login`` offers: stored routers, the
inventory's devices that netprint classifies as router / access point / network gear, the
default gateway, and every host those (and the inventory's web-serving devices) whose
GET-only driver probe matches.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import sys
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from . import addresses, credentials, credentials_legacy, drivers
from ._errors import (
    MissingTargetError,
    NetworkError,
    RouterCliError,
    UsageError,
)
from .config import db_path
from .http import normalize_base
from .lan import world as _world
from .models import is_ipv4, is_mac, normalize_mac

ROUTER_CATEGORIES = frozenset({"router", "access-point"})
PROBE_TIMEOUT_S = 3.0
PROBE_WORKERS = 8
MAX_PROBED = 48
HELP = "IP, MAC (any of the router's), name (unique prefix OK), driver or model"


@dataclass
class Router:
    """A router router-cli knows: a stored login, an inventory device, or both."""

    mac: str
    macs: tuple[str, ...]
    name: str = ""
    driver: str = ""
    model: str = ""
    ip: str | None = None  # last known (cache / inventory): display only, locate() verifies
    login: str = "none"  # ok | none | stale | pending
    entry: credentials.Entry | None = None
    aliases: tuple[str, ...] = ()  # other names the inventory knows it by
    category: str = ""  # what netprint says it is
    label: str = ""  # what netprint calls it ("Xiaomi Router AX3000")
    sources: list[str] = field(default_factory=list)

    def has_mac(self, mac: str) -> bool:
        return mac.lower() in self.macs

    def shown(self) -> str:
        return self.name or (self.aliases[0] if self.aliases else "") or self.model or self.mac


# ── the inventory, read-only ─────────────────────────────────────────────────
def _open_inventory() -> Any:
    """The inventory when one exists (never created here), else None."""
    path = db_path()
    if not path.exists():
        return None
    from .inventory import Inventory

    try:
        return Inventory(path)
    except (sqlite3.Error, OSError):
        return None


def history_ips(macs: Sequence[str]) -> list[str]:
    """Every address the inventory has seen a device with one of these MACs at, newest
    first (its current address first)."""
    inv = _open_inventory()
    if inv is None:
        return []
    out: list[str] = []
    try:
        for mac in macs:
            row = inv.db.execute("SELECT ip FROM devices WHERE mac = ?", (mac,)).fetchone()
            if row and row["ip"] and row["ip"] not in out:
                out.append(str(row["ip"]))
            for r in inv.db.execute(
                "SELECT ip FROM ip_history WHERE mac = ? ORDER BY last_seen DESC", (mac,)
            ):
                if r["ip"] not in out:
                    out.append(str(r["ip"]))
    except sqlite3.Error:
        return out
    finally:
        inv.close()
    return out


def _inventory_devices() -> list[dict[str, Any]]:
    inv = _open_inventory()
    if inv is None:
        return []
    try:
        return list(inv.devices("all", favicons=False))
    except (sqlite3.Error, RouterCliError):
        return []
    finally:
        inv.close()


# ── stored routers ───────────────────────────────────────────────────────────
_HEALED: set[str] = set()


def stored(states: tuple[str, ...] = ("ok",)) -> list[credentials.Entry]:
    """The stored logins. A pending entry (its address did not answer when the file was
    migrated) is retried once per process, the first time anyone asks."""
    data = credentials.load_file()
    key = str(credentials.path())
    if data.get("pending") and key not in _HEALED and not credentials.migration_off():
        _HEALED.add(key)
        credentials_legacy.heal()
    return credentials.entries(states)


def _router_of(entry: credentials.Entry) -> Router:
    seen = addresses.previous(list(entry.macs))
    return Router(
        mac=entry.mac,
        macs=entry.macs,
        name=entry.name,
        driver=entry.driver,
        ip=seen.ip if seen else None,
        login="ok",
        entry=entry,
        sources=["credentials"],
    )


MERGED_FIELDS = ("name", "model", "driver", "ip", "category", "label")


def _merge(routers: list[Router], extra: Router) -> None:
    """Join ``extra`` to the router that shares one of its MACs (else add it)."""
    known = next((r for r in routers if set(r.macs) & set(extra.macs)), None)
    if known is None:
        routers.append(extra)
        return
    if known.entry is None:
        known.macs = tuple(dict.fromkeys([*known.macs, *extra.macs]))
    # else: a stored router's identity is exactly the MACs of its entry. The inventory may group
    # other devices with it (a Home Assistant device, a nearby MAC); that is for display and
    # naming only and must never decide which box is "the router" (lookup, cache, credentials).
    for attr in MERGED_FIELDS:
        setattr(known, attr, getattr(known, attr) or getattr(extra, attr))
    known.aliases = tuple(dict.fromkeys([*known.aliases, *extra.aliases]))
    known.sources += [s for s in extra.sources if s not in known.sources]


def _router_of_device(d: dict[str, Any]) -> Router:
    ifaces = d.get("interfaces") or []
    macs = tuple(dict.fromkeys([d["mac"], *(i["mac"] for i in ifaces)]))
    # the MAC ARP shows for the address is the router's identity
    primary = next((i["mac"] for i in ifaces if i.get("ip") and i["ip"] == d.get("ip")), d["mac"])
    macs = tuple(dict.fromkeys([primary, *macs]))
    aliases = tuple(str(n) for n in d.get("names") or [])
    name = d.get("friendly_name") or ""  # the name the device calls itself or the user gave it
    return Router(
        mac=primary,
        macs=macs,
        name=str(name),
        model=str(d.get("model") or d.get("product") or ""),
        ip=d.get("ip"),
        category=str(d.get("category") or ""),
        label=str(d.get("display_name") or ""),
        aliases=aliases,
        sources=["inventory"],
    )


def _device_macs(d: dict[str, Any]) -> set[str]:
    return {d["mac"], *(i["mac"] for i in d.get("interfaces") or [])}


def is_router_device(d: dict[str, Any]) -> bool:
    """netprint's verdict: a router, an access point or other network gear."""
    return not d.get("is_self") and (
        d.get("category") in ROUTER_CATEGORIES or bool(d.get("is_network_gear"))
    )


def known_routers(include_inventory: bool = True) -> list[Router]:
    """Stored routers joined with the inventory's router-like devices (by any shared MAC)."""
    out: list[Router] = []
    for e in stored():
        _merge(out, _router_of(e))
    if include_inventory:
        for d in _inventory_devices():
            # a router-like device is a router; whatever else the inventory knows about a
            # stored router (its model, the names it answers to) joins it
            if is_router_device(d) or any(set(r.macs) & _device_macs(d) for r in out):
                _merge(out, _router_of_device(d))
    return out


# ── selectors ────────────────────────────────────────────────────────────────
def _describe(r: Router) -> str:
    return f"{r.shown()} ({r.mac}, {r.ip or 'no known ip'}, {r.driver or 'no driver'})"


def ambiguous(selector: str, matches: list[Router], kind: str) -> UsageError:
    listed = "; ".join(_describe(r) for r in matches[:10])
    more = f" (+{len(matches) - 10} more)" if len(matches) > 10 else ""
    return UsageError(
        what=f"{selector!r} matches {len(matches)} routers ({kind})",
        why=f"candidates: {listed}{more}",
        how="type more of the name, or give a MAC or an IP address",
    )


def _canonical_driver(text: str) -> str | None:
    key = drivers.ALIASES.get(text.lower(), text.lower())
    return key if key in drivers.DRIVERS else None


def _names(r: Router) -> list[str]:
    return [n.casefold() for n in (r.name, *r.aliases) if n]


def _name_hit(name: str, wanted: str, how: str) -> bool:
    if how == "exact":
        return name == wanted
    return name.startswith(wanted) if how == "prefix" else wanted in name


def _by_name(pool: Sequence[Router], wanted: str, how: str) -> list[Router]:
    return [r for r in pool if any(_name_hit(n, wanted, how) for n in _names(r))]


def _by_mac(pool: Sequence[Router], text: str) -> list[Router]:
    return [r for r in pool if is_mac(text) and r.has_mac(normalize_mac(text))]


def _by_driver(pool: Sequence[Router], text: str) -> list[Router]:
    driver = _canonical_driver(text)
    return [r for r in pool if driver and _canonical_driver(r.driver) == driver]


def matches(selector: str, pool: Sequence[Router]) -> tuple[str, list[Router]]:
    """(kind, routers) of the first selector kind that matches anything in ``pool``; the
    kinds, in order: MAC, exact name, driver, name prefix, name part, model."""
    text = (selector or "").strip()
    if not text:
        raise UsageError(what="empty router selector", why="", how=f"give a {HELP}")
    wanted = text.casefold()
    stages = (
        ("MAC", _by_mac(pool, text)),
        ("name", _by_name(pool, wanted, "exact")),
        ("driver", _by_driver(pool, text)),
        ("name prefix", _by_name(pool, wanted, "prefix")),
        ("name part", _by_name(pool, wanted, "part")),
        ("model", [r for r in pool if wanted in r.model.casefold()]),
    )
    return next(((kind, found) for kind, found in stages if found), ("", []))


def no_match(text: str, pool: Sequence[Router]) -> MissingTargetError:
    known = sorted({r.shown() for r in pool}, key=str.casefold)
    return MissingTargetError(
        what=f"no router matches {text!r}",
        why="it is not the MAC, name, driver or model of a stored or inventoried router",
        how=(
            f"known routers: {', '.join(known[:15])}"
            if known
            else "run `router login` (it lists the routers on the LAN) or `router discover`"
        ),
    )


def select(selector: str, pool: Sequence[Router]) -> Router:
    """The one router in ``pool`` a MAC / name / driver / model selector names; more than one
    is an error listing them (never a guess), none is an error listing what is known."""
    kind, found = matches(selector, pool)
    if len(found) == 1:
        return found[0]
    if found:
        raise ambiguous(selector.strip(), found, kind)
    raise no_match(selector.strip(), pool)


# ── a router to talk to ──────────────────────────────────────────────────────
@dataclass
class Target:
    """What a command needs to talk to one router."""

    base: str  # http://<ip>[:port]: what the transport gets
    ip: str
    mac: str | None  # the MAC answering at ip, when it could be learned
    router: Router | None
    source: str  # --host | ROUTER_CLI_HOST | --router | credentials default | gateway
    entry: credentials.Entry | None = None  # the stored login of that router
    pinned: bool = False  # the endpoint is the https one its login stored: never downgraded

    @property
    def name(self) -> str:
        return self.router.shown() if self.router else self.ip


def _announce_move(router: Router, located: addresses.Located) -> None:
    if located.moved_from:
        print(
            f"router: {router.shown()} moved {located.moved_from} -> {located.ip}", file=sys.stderr
        )


def locate(router: Router, *, deep: bool = True, announce: bool = True) -> addresses.Located:
    """Where ``router`` is now (verified by its MAC); says so when it moved."""
    located = addresses.locate(
        router.macs,
        label=f"router {router.shown()!r}",
        history=lambda: history_ips(router.macs),
        deep=deep,
    )
    if announce:
        _announce_move(router, located)
    return located


def _host_part(raw: str) -> str:
    return (
        credentials.host_key(raw).split("/", 1)[0].rsplit(":", 1)[0]
        if ":" in credentials.host_key(raw)
        else credentials.host_key(raw).split("/", 1)[0]
    )


def _endpoint_at(entry: credentials.Entry, ip: str, port: int) -> str:
    """``entry``'s endpoint at ``ip``, on ``port`` when the user named one."""
    return f"{entry.scheme or 'http'}://{ip}" + (f":{port}" if port else "")


def _given_port(raw: str) -> int:
    """The port typed after the address (``192.168.0.1:8080``), or 0."""
    given = credentials.host_key(raw).split("/", 1)[0]
    if given.startswith("["):  # [v6-address]:port
        tail = given.partition("]")[2]
        if not tail.startswith(":"):
            return 0
        text = tail[1:]
    elif given.count(":") == 1:
        text = given.rsplit(":", 1)[1]
    else:  # a bare IPv6 address, or no port at all
        return 0
    # str.isdigit() is true for superscripts too, which int() then refuses
    if not (text.isascii() and text.isdigit()) or not 0 < int(text) <= 65535:
        raise UsageError(
            what=f"{raw!r} has an invalid port",
            why=f"{text!r} is not a port number (1-65535)",
            how="write it like 192.168.0.1:8443",
        )
    return int(text)


def _pinned(entry: credentials.Entry | None, base: str) -> bool:
    """Whether ``base`` is the https endpoint a stored login pinned (so a failure to reach it
    must be refused, never retried over plain http)."""
    return bool(entry and entry.pinned_https and base.startswith("https://"))


def raw_target(raw: str, source: str) -> Target:
    """An address the user gave: ``--host`` / ``ROUTER_CLI_HOST`` / an IP selector. Learns the
    MAC answering there (one probe), finds the stored router with it and refreshes the cache."""
    base = normalize_base(raw)
    host = _host_part(raw)
    explicit = "://" in raw  # only a scheme is a choice; a bare port keeps the stored scheme
    given_port = _given_port(raw)  # an invalid port stops here, before any probe
    mac = _world.WORLD.mac_at(host) if is_ipv4(host) else None
    router = None
    entry = None
    if mac:
        entry = credentials.entry(mac)
        router = next((r for r in known_routers() if r.has_mac(mac)), None)
        addresses.remember(entry.mac if entry else router.mac if router else mac, host, "host")
    # the login is the one stored for the MAC that answers; an inventory grouping of two
    # devices is a display matter and authorises nothing
    if entry and not explicit:
        base = _endpoint_at(entry, host, given_port or entry.port)  # its login's scheme
    return Target(base, host, mac, router, source, entry, pinned=_pinned(entry, base))


def resolve(host: str | None, selector: str | None) -> Target:
    """The router a command talks to, highest precedence first: ``host`` (--host, else
    ROUTER_CLI_HOST) as a raw address; a selector; the stored default router; the gateway."""
    raw = host or os.environ.get("ROUTER_CLI_HOST")
    if raw:
        return raw_target(raw, "--host" if host else "ROUTER_CLI_HOST")
    if selector:
        return _resolve_selector(selector)
    stored()  # retries the pending entries first: a router that is back may be the default
    default = credentials.default_id()
    stored_default = next(
        (r for r in known_routers(include_inventory=False) if default and r.has_mac(default)),
        None,
    )
    if stored_default:
        return _locate_target(stored_default, "credentials default")
    gateway = _world.WORLD.gateway()
    if gateway:
        return raw_target(gateway, "gateway")
    raise UsageError(
        what="no router address",
        why="no --host, no ROUTER_CLI_HOST, no --router, no stored default router, no gateway",
        how="pass --host 192.168.0.1 or --router <name|mac> (`router login` stores routers)",
    )


def _resolve_selector(selector: str) -> Target:
    if is_ipv4(selector.strip()):
        return raw_target(selector.strip(), "--router")
    try:
        router = select(selector, known_routers())
    except MissingTargetError:
        if is_mac(selector):  # a MAC nobody stored: the LAN may still know it
            return _target_by_mac(normalize_mac(selector))
        raise
    return _locate_target(router, "--router")


def _target_by_mac(mac: str) -> Target:
    for ip, n in _world.WORLD.neighbors().items():
        if n.mac == mac and n.state not in ("FAILED", "INCOMPLETE"):
            target = raw_target(ip, "--router")
            if target.mac == mac:  # the table remembers; the address must still answer as it
                return target
    raise MissingTargetError(
        what=f"no router with MAC {mac} is known and it is not in the neighbour table",
        why="it is not stored, not in the inventory and nothing on the LAN has answered as it",
        how="run `router login --list` to see the routers on the LAN, or give its IP",
    )


def _locate_target(router: Router, source: str) -> Target:
    located = locate(router)
    held = router.entry if router.entry and located.mac in router.entry.macs else None
    entry = held or credentials.entry(located.mac)
    base = entry.base_for(located.ip) if entry else f"http://{located.ip}"
    return Target(
        base=base,
        ip=located.ip,
        mac=located.mac,
        router=router,
        source=source,
        entry=entry,
        pinned=_pinned(entry, base),
    )


def mac_of_host(ip: str) -> str | None:
    """The MAC answering at ``ip``: the neighbour table when the kernel confirmed it just
    now, else one probe."""
    n = _world.WORLD.neighbors().get(ip)
    if n and n.mac and n.state == "REACHABLE":
        return n.mac
    return _world.WORLD.mac_at(ip)


def entry_for_host(host: str) -> credentials.Entry | None:
    """The stored login of the router answering at ``host`` (by MAC), or None."""
    ip = _host_part(host)
    if not is_ipv4(ip):
        return None
    mac = mac_of_host(ip)
    return credentials.entry(mac) if mac else None


def stored_macs(mac: str | None) -> tuple[str, ...]:
    """Every MAC the stored router that owns ``mac`` reported of itself (empty: none stored, or
    no ``mac``). Reads credentials.json only: nothing is probed, an old file is not migrated."""
    with credentials.no_migration():
        found = credentials.entry(mac or "")
    return found.macs if found else ()


def stored_hosts(driver: str, *, last_known: bool = False) -> list[tuple[str, credentials.Entry]]:
    """(address, login) of every stored router of this driver family that can be found
    without a sweep (cache, neighbour table, inventory). The ones that cannot are skipped,
    unless ``last_known``: then the address it was last seen at (cache, else inventory) is
    given for them too, unverified (a caller that reports "silent" rows wants them)."""
    out: list[tuple[str, credentials.Entry]] = []
    for e in stored():
        if _canonical_driver(e.driver) != _canonical_driver(driver):
            continue
        try:
            located = addresses.locate(
                e.macs, label=e.name or e.mac, history=partial(history_ips, e.macs), deep=False
            )
        except NetworkError:
            if not last_known:
                continue
            seen = addresses.previous(list(e.macs))
            ip = seen.ip if seen else next(iter(history_ips(e.macs)), "")
            if ip:
                out.append((ip, e))
            continue
        out.append((located.ip, e))
    return out


# ── candidates for `router login` ────────────────────────────────────────────
@dataclass
class Candidate:
    router: Router
    ip: str | None
    found: tuple[str, str] | None = None  # (driver, model) the GET-only probes recognised
    why: list[str] = field(default_factory=list)
    stale: credentials.Entry | None = None  # a stored login saved for another device here
    reachable: bool = True

    @property
    def driver(self) -> str:
        return self.found[0] if self.found else self.router.driver

    @property
    def model(self) -> str:
        return (self.found[1] if self.found else "") or self.router.model


def _probe(base: str) -> tuple[str, str] | None:
    try:
        return drivers.detect(_world.WORLD.transport(base, PROBE_TIMEOUT_S))
    except RouterCliError:
        return None


class _Roster:
    """The candidates being collected: one per MAC identity, indexed by address."""

    def __init__(self) -> None:
        self.cands: list[Candidate] = []
        self.by_ip: dict[str, Candidate] = {}

    def add(self, router: Router, ip: str | None, why: str) -> Candidate:
        known = next((c for c in self.cands if set(c.router.macs) & set(router.macs)), None)
        if known is None:
            known = Candidate(router, ip, why=[why])
            self.cands.append(known)
        else:
            _merge([known.router], router)
            if known.reachable:  # a stored router nobody answered for keeps no address
                known.ip = known.ip or ip
            if why not in known.why:
                known.why.append(why)
        if known.ip:
            self.by_ip[known.ip] = known
        return known

    def add_stored(self) -> None:
        pool: list[Router] = []
        for e in stored():
            _merge(pool, _router_of(e))
        for r in pool:
            located: addresses.Located | None = None
            with contextlib.suppress(NetworkError):
                located = addresses.locate(
                    r.macs, label=r.shown(), history=partial(history_ips, r.macs), deep=False
                )
            c = self.add(r, located.ip if located else None, "stored login")
            c.reachable = located is not None
            if located and located.moved_from:
                print(
                    f"router: {r.shown()} moved {located.moved_from} -> {located.ip}",
                    file=sys.stderr,
                )

    def add_gateway(self) -> None:
        gateway = _world.WORLD.gateway()
        gw_mac = _world.WORLD.mac_at(gateway) if gateway else None
        if not gw_mac:
            return
        existing = next((c for c in self.cands if gw_mac in c.router.macs), None)
        if existing is None:
            router = Router(mac=gw_mac, macs=(gw_mac,), ip=gateway, sources=["gateway"])
            self.add(router, gateway, "default gateway")
            return
        existing.why.append("default gateway")
        existing.ip, existing.reachable = gateway, True  # its MAC answers there now
        if existing.router.entry is None:
            existing.router.mac = gw_mac  # an unstored group is stored under the MAC verified here
        self.by_ip[gateway] = existing

    def probe(self, web_serving: list[tuple[Router, str]]) -> None:
        """Ask every candidate's address, and the web hosts the inventory offered, which driver
        (if any) recognises it (GET only); a recognised web host becomes a candidate."""
        ips = [c.ip for c in self.cands if c.ip][:MAX_PROBED]
        ips += [ip for _r, ip in web_serving if ip not in ips][: MAX_PROBED - len(ips)]
        bases = [self._base_of(ip) for ip in ips]
        with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as executor:
            found_by_ip = dict(zip(ips, executor.map(_probe, bases), strict=True))
        for router, ip in web_serving:
            if found_by_ip.get(ip):
                self.add(router, ip, "driver probe")
        self._apply(found_by_ip)

    def _base_of(self, ip: str) -> str:
        """Where to look at ``ip``: the endpoint a stored login of the router there succeeded on
        (an https router is not asked over http), else plain http."""
        hit = self.by_ip.get(ip)
        entry = hit.router.entry if hit else None
        return entry.base_for(ip) if entry else f"http://{ip}"

    def _apply(self, found_by_ip: dict[str, tuple[str, str] | None]) -> None:
        for ip, found in found_by_ip.items():
            hit = self.by_ip.get(ip)
            if hit and found:
                hit.found = found
                hit.router.driver = hit.router.driver or found[0]
                hit.router.model = hit.router.model or found[1]
                if "driver probe" not in hit.why:
                    hit.why.append("driver probe")


def _inventory_offers() -> list[tuple[Router, str, str]]:
    """What the inventory offers as (router, address, why), each address CONFIRMED by asking
    the LAN which MAC answers there: a box that is not the one the inventory described (the
    address was re-leased since) is not offered."""
    offered: list[tuple[Router, str, str]] = []
    for d in _inventory_devices():
        ip = d.get("ip")
        if not ip or not d.get("online") or d.get("is_self"):
            continue
        if is_router_device(d):
            offered.append(
                (_router_of_device(d), ip, f"netprint: {d.get('category') or 'network gear'}")
            )
        elif any(s.get("reachable") is not False for s in d.get("services") or []):
            offered.append((_router_of_device(d), ip, "driver probe"))
    offered = offered[: MAX_PROBED * 2]
    ips = list(dict.fromkeys(ip for _r, ip, _w in offered))
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as executor:
        answering = dict(zip(ips, executor.map(_world.WORLD.mac_at, ips), strict=True))
    return [(r, ip, why) for r, ip, why in offered if answering.get(ip) in r.macs]


def candidates(*, probe: bool = True) -> list[Candidate]:
    """Every router worth offering a login to, one per MAC identity (see
    :func:`_inventory_offers` for why an inventory address is only a hint)."""
    roster = _Roster()
    roster.add_stored()
    offered = _inventory_offers()
    for router, ip, why in offered:
        if why != "driver probe":
            roster.add(router, ip, why)
    web_serving = [(router, ip) for router, ip, why in offered if why == "driver probe"]
    roster.add_gateway()
    if probe:
        roster.probe(web_serving)
    # a stored login saved for a device that is no longer the one at an address
    for e in credentials.entries(("stale",)):
        hit = roster.by_ip.get(e.host)
        if hit:
            hit.stale = e
    return sorted(roster.cands, key=lambda c: _ip_key(c.ip))


def _ip_key(ip: str | None) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in (ip or "").split("."))
    except ValueError:
        return (999,)


def macs_of(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(normalize_mac(m) for m in items if m and is_mac(m)))


# ── what a login teaches the inventory ───────────────────────────────────────
def learn(
    mac: str,
    ip: str,
    *,
    driver: str,
    vendor: str,
    model: str,
    firmware: str,
    macs: Sequence[str],
    name: str | None = None,
) -> None:
    """Write what a successful login learned into the inventory, so ``router inventory list``
    shows the router's brand / model (netprint reads the ``host`` fact), its address and,
    when the user named it, its name (an alias). The inventory is created if there is none."""
    from .inventory import Inventory, Sighting

    fact = {
        "driver": driver,
        "vendor": vendor,
        "model": model,
        "firmware": firmware,
        "macs": list(macs),
    }
    # netprint reads a device's ``host`` facts as signals; ``router.*`` is what its rule for a
    # router's own API answer (brand, model, firmware) matches on
    host = {
        f"router.{k}": v
        for k, v in (("vendor", vendor), ("model", model), ("firmware", firmware))
        if v
    }
    with Inventory() as inv:
        inv.record_discovery(
            [
                Sighting(
                    mac,
                    ip,
                    facts={"router": fact, "host": host},
                    names=[(name, "login")] if name else [],
                )
            ],
            full_sweep=False,
        )
        if name:
            inv.set_alias(mac, name=name)
