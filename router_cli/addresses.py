"""addresses — where a router is NOW, found again by its MAC.

A router's address changes (DHCP renew, a re-numbered LAN, a mesh node that took another
lease); its MAC does not. So ``credentials.json`` holds no address at all, and this module is
the only place an address is kept: a small DISPOSABLE cache,
``$XDG_CACHE_HOME/router-cli/addresses.json``, ``{mac: {ip, seen_at, via}}``. Deleting it (or
corrupting it) never breaks anything: the next lookup just starts at the next step.

:func:`locate` runs the chain below and stops at the first VERIFIED hit; every candidate
address is checked by asking the LAN which MAC answers there, and it must be one of the
router's MACs. The cache never overrides that check, and nothing is ever "the device at the
cached address" when its MAC is another one.

    1. the cached address          one probe: the MAC answering there is the router's
    2. the kernel neighbour table  an entry whose MAC is the router's (no packet when fresh)
    3. the inventory's history     every address a device with that MAC has had
    4. a sweep of the subnet       ICMP + ARP, accepting only replies carrying a known MAC
    5. a full ``discover`` run     mDNS/SSDP, then the table and the inventory again

Steps 4 and 5 are ``deep``; a caller that must stay fast (a background timer, ``discover``
itself, which would recurse) passes ``deep=False``. Failure names the steps that ran.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import durable
from ._errors import NetworkError, RouterCliError
from .config import cache_dir
from .lan import world as _world
from .lan.sweep import DEAD_STATES

FILENAME = "addresses.json"
MAX_HISTORY_PROBES = 6  # inventory candidates verified one by one (each costs one probe)
QUICK_HISTORY_PROBES = 3  # ... when the caller must stay fast (deep=False)
REFRESH_S = 3600  # an unchanged sighting is rewritten at most this often


@dataclass(frozen=True)
class Sighting:
    ip: str
    seen_at: str
    via: str


@dataclass
class Located:
    ip: str
    mac: str  # the one of the router's MACs that answered
    via: str  # cache | neighbour | inventory | sweep | discover | host
    moved_from: str | None = None  # the cached address, when it was another one
    steps: list[str] = field(default_factory=list)


def cache_path() -> Path:
    return cache_dir() / FILENAME


def _now() -> datetime:
    return datetime.now(UTC)


def load() -> dict[str, Sighting]:
    """The cache, or {} when it is missing or unreadable (it is disposable)."""
    try:
        raw = json.loads(cache_path().read_text(encoding="utf-8"))
        rows = raw["addresses"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    out: dict[str, Sighting] = {}
    if not isinstance(rows, dict):
        return out
    for mac, row in rows.items():
        if isinstance(row, dict) and isinstance(row.get("ip"), str) and row["ip"]:
            out[str(mac).lower()] = Sighting(
                row["ip"], str(row.get("seen_at") or ""), str(row.get("via") or "")
            )
    return out


def previous(macs: Sequence[str]) -> Sighting | None:
    """The cached sighting of a router (under any of its MACs)."""
    cache = load()
    return next((cache[m] for m in macs if m in cache), None)


def _private_dir(folder: Path) -> None:
    """The cache directory, created readable by its owner only (it holds where each router is).
    One that exists is left as it is: ``ROUTER_CLI_CACHE_DIR`` may name a shared directory."""
    folder.mkdir(parents=True, exist_ok=True, mode=stat.S_IRWXU)


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    """Serialise the read-modify-write of the cache across processes (``flock`` on a sidecar
    file), so two commands recording different routers keep both sightings."""
    if sys.platform == "win32":
        yield
        return
    import fcntl

    lock = cache_path().with_name(FILENAME + ".lock")
    _private_dir(lock.parent)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock


def remember(mac: str, ip: str, via: str) -> None:
    """Record that router ``mac`` is at ``ip``. Best effort: a cache that cannot be written
    costs a lookup next time, never a failure."""
    try:
        with _locked():
            _write(mac, ip, via)
    except OSError:
        return


def _write(mac: str, ip: str, via: str) -> None:
    _private_dir(cache_path().parent)
    cache = load()
    old = cache.get(mac)
    now = _now()
    if old and old.ip == ip and old.via == via and _age_s(old.seen_at, now) < REFRESH_S:
        return
    cache[mac] = Sighting(ip, now.replace(microsecond=0).isoformat(), via)
    rows = {m: {"ip": s.ip, "seen_at": s.seen_at, "via": s.via} for m, s in sorted(cache.items())}
    path = cache_path()
    fd, name = tempfile.mkstemp(prefix=".addresses-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"version": 1, "addresses": rows}, indent=2) + "\n")
            durable.sync(handle)
        durable.replace(name, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


def _age_s(seen_at: str, now: datetime) -> float:
    try:
        return (now - datetime.fromisoformat(seen_at)).total_seconds()
    except (ValueError, TypeError):  # unreadable, or without a time zone: treat as old
        return float("inf")


class _Lookup:
    """One run of the chain: what was asked, what was tried, what each step said."""

    def __init__(
        self,
        macs: Sequence[str],
        label: str,
        history: Callable[[], Sequence[str]],
        deep: bool,
    ) -> None:
        self.wanted = {m.lower() for m in macs}
        self.key = macs[0].lower()
        self.label = label
        self.history = history
        self.deep = deep
        self.world = _world.WORLD
        self.seen = previous(list(self.wanted))
        self.steps: list[str] = []
        self.tried: set[str] = set()
        self.ambiguous: set[str] = set()  # addresses that share the router's MAC (never accepted)

    def verified(self, ip: str) -> str | None:
        """The router's MAC when it is the one answering at ``ip``."""
        self.tried.add(ip)
        mac = self.world.mac_at(ip)
        return mac if mac and mac.lower() in self.wanted else None

    def done(self, ip: str, mac: str, via: str) -> Located:
        moved = self.seen.ip if self.seen and self.seen.ip != ip else None
        remember(self.key, ip, via)
        return Located(ip, mac.lower(), via, moved, self.steps)

    def from_cache(self) -> Located | None:
        if not self.seen:
            self.steps.append("cache: no address remembered")
            return None
        mac = self.verified(self.seen.ip)
        if mac:
            self.steps.append(f"cache: {self.seen.ip}")
            return self.done(self.seen.ip, mac, "cache")
        self.steps.append(f"cache: {self.seen.ip} answers as another device or not at all")
        return None

    def from_table(self, step: str) -> Located | None:
        here = [
            ip
            for ip, n in self.world.neighbors().items()
            if n.mac and n.mac.lower() in self.wanted and n.state not in DEAD_STATES
        ]
        if len(here) > 1:
            # one MAC at several addresses: a proxy-ARP / MAC-NAT relay answers for hosts
            # behind it, so the MAC proves nothing about WHICH address is the router
            self.steps.append(f"{step}: this MAC is listed at {len(here)} addresses; not guessing")
            self.ambiguous.update(here)
            return None
        for ip in here:
            mac = self.verified(ip)  # a table entry is a memory: ask once before trusting it
            if mac:
                self.steps.append(f"{step}: {ip} (verified)")
                return self.done(ip, mac, "neighbour")
            self.steps.append(f"{step}: {ip} no longer answers as this router")
        return None

    def from_history(self, step: str) -> Located | None:
        limit = MAX_HISTORY_PROBES if self.deep else QUICK_HISTORY_PROBES
        asked = [ip for ip in self.history() if ip not in self.tried][:limit]
        for ip in asked:
            mac = self.verified(ip)
            if mac:
                self.steps.append(f"{step}: {ip}")
                return self.done(ip, mac, "inventory")
        found = f"{len(asked)} address(es) tried" if asked else "nothing new"
        self.steps.append(f"{step}: {found}")
        return None

    def from_sweep(self) -> Located | None:
        try:
            swept = [ip for ip, mac in self.world.sweep().items() if mac.lower() in self.wanted]
        except RouterCliError as exc:
            self.steps.append(f"subnet sweep: {exc.what}")
            return None
        if len(swept) > 1:
            self.steps.append(
                f"subnet sweep: this MAC answers at {len(swept)} addresses; not guessing"
            )
        elif swept:
            ip = swept[0]
            mac = None if ip in self.tried or ip in self.ambiguous else self.verified(ip)
            if mac:
                self.steps.append(f"subnet sweep: {ip}")
                return self.done(ip, mac, "sweep")
            self.steps.append(f"subnet sweep: {ip} did not confirm")
        else:
            self.steps.append("subnet sweep: not among the hosts that answered")
        return None

    def from_discover(self) -> Located | None:
        try:
            self.world.discover()
        except RouterCliError as exc:
            self.steps.append(f"discover: {exc.what}")
            return None
        hit = self.from_table("discover") or self.from_history("discover")
        if not hit:
            self.steps.append("discover: not seen")
        return hit

    def failure(self) -> NetworkError:
        return NetworkError(
            what=f"could not find {self.label} on the LAN",
            why="; ".join(self.steps),
            how="check that it is powered and on this network; `router login --list` shows "
            "what is visible; `router status --host <ip>` (any command) talks to an address "
            "directly",
        )


def locate(
    macs: Sequence[str],
    *,
    label: str,
    history: Callable[[], Sequence[str]] = lambda: (),
    deep: bool = True,
) -> Located:
    """The address of the router whose MACs are ``macs`` (primary first), verified.

    ``history`` yields the addresses the inventory remembers for it (newest first), asked
    lazily and again after a ``discover`` run. Raises :class:`NetworkError` naming every
    step that ran when none of them found it."""
    look = _Lookup(macs, label, history, deep)
    hit = look.from_cache() or look.from_table("neighbour table")
    if not hit:
        look.steps.append("neighbour table: not listed")
        hit = look.from_history("inventory history")
    if not hit and deep:
        hit = look.from_sweep() or look.from_discover()
    if hit:
        return hit
    raise look.failure()
