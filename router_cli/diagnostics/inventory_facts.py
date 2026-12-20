"""inventory_facts — what the local inventory database knows, read-only.

The inventory (``router discover`` / ``router inventory update``) remembers every device the
network has shown. Diagnostics reads it through its own read-only SQLite connection — never
through :class:`~router_cli.inventory.Inventory`, which creates and migrates the database — so
asking "is anything missing?" can neither create nor change it.

What a diagnosis takes from it: the gateway and every address-and-MAC pair that ever held its
address, the Xiaomi mesh nodes with what they reported (mode, ROM, root or satellite), the
devices that are *always* there (seen in nearly every sweep of the last week) and how old the
inventory is — a stale inventory says nothing about who is online now.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ALWAYS_ON_SHARE = 0.9  # seen in this share of the week's sweeps
ALWAYS_ON_MIN_SWEEPS = 100  # ... of at least this many (a 5-minute timer makes ~2000 a week)


class InventoryUnavailable(Exception):
    """The inventory cannot be read; the message says why and what to run."""


@dataclass(frozen=True)
class Holder:
    """A MAC that has held an address, as ``ip_history`` remembers it."""

    mac: str
    vendor: str | None
    first_seen: datetime | None
    last_seen: datetime | None


@dataclass(frozen=True)
class DeviceFact:
    mac: str
    ip: str | None
    name: str | None
    vendor: str | None
    online: bool
    last_seen: datetime | None
    presence: float | None = None  # share of the window's sweeps that saw it


@dataclass(frozen=True)
class MeshNodeFact:
    mac: str
    ip: str | None
    name: str | None  # the router name, else its placement
    location: str | None
    model: str | None
    rom: str | None
    ap_mode: bool | None  # True: bridge/AP; False: router mode; None: not reported
    root: bool | None
    online: bool
    last_seen: datetime | None


@dataclass(frozen=True)
class ServiceFact:
    """A web service of an online device whose last health check failed."""

    mac: str
    ip: str | None
    name: str | None  # the device's name
    port: int
    scheme: str | None
    title: str | None
    error: str | None
    http_status: int | None
    checked_at: datetime | None


@dataclass(frozen=True)
class InventoryFacts:
    path: str
    last_sweep: datetime | None
    last_poll: datetime | None
    sweeps_in_window: int
    router: dict[str, str | None]  # driver, model, host the last poll saw
    gateway: DeviceFact | None
    mesh_nodes: tuple[MeshNodeFact, ...]
    always_on: tuple[DeviceFact, ...] = ()
    holders: dict[str, tuple[Holder, ...]] = field(default_factory=dict)  # gateway address -> MACs
    down_services: tuple[ServiceFact, ...] = ()


def _when(text: object) -> datetime | None:
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text))
    except ValueError:
        return None


def _json(value: object) -> dict[str, Any]:
    try:
        data = json.loads(str(value or "{}"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def load_inventory(
    path: Path,
    now: datetime,
    *,
    window: timedelta = timedelta(days=7),
    gateway_ip: str | None = None,
) -> InventoryFacts:
    """Read the facts; raises :class:`InventoryUnavailable` when there is nothing to read."""
    if not path.exists():
        raise InventoryUnavailable(
            f"no inventory database at {path}; `router discover` (every 5 minutes from a timer) "
            "or `router inventory update` creates it"
        )
    try:
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3)
    except sqlite3.Error as exc:
        raise InventoryUnavailable(f"cannot open {path}: {exc}") from exc
    db.row_factory = sqlite3.Row
    try:
        return _read(db, str(path), now, window, gateway_ip)
    except sqlite3.Error as exc:
        raise InventoryUnavailable(f"cannot read {path}: {exc}") from exc
    finally:
        db.close()


def _device(row: sqlite3.Row, seen: dict[str, int], sweeps: int) -> DeviceFact:
    mac = str(row["mac"])
    return DeviceFact(
        mac=mac,
        ip=row["ip"],
        name=row["alias_name"] or row["hostname"],
        vendor=row["vendor"],
        online=bool(row["online"]),
        last_seen=_when(row["last_seen"]),
        presence=(seen.get(mac, 0) / sweeps) if sweeps else None,
    )


def _holders(
    db: sqlite3.Connection, rows: dict[str, sqlite3.Row], addresses: set[str]
) -> dict[str, tuple[Holder, ...]]:
    """Every MAC that ever held each address, oldest holder first."""
    holders: dict[str, tuple[Holder, ...]] = {}
    for address in addresses:
        found = db.execute(
            "SELECT mac, first_seen, last_seen FROM ip_history WHERE ip = ? ORDER BY last_seen",
            (address,),
        )
        holders[address] = tuple(
            Holder(
                mac=str(r["mac"]),
                vendor=rows[str(r["mac"])]["vendor"] if str(r["mac"]) in rows else None,
                first_seen=_when(r["first_seen"]),
                last_seen=_when(r["last_seen"]),
            )
            for r in found
        )
    return holders


def _down_services(db: sqlite3.Connection) -> tuple[ServiceFact, ...]:
    return tuple(
        ServiceFact(
            mac=str(r["mac"]),
            ip=r["ip"],
            name=r["alias_name"] or r["hostname"],
            port=int(r["port"]),
            scheme=r["scheme"],
            title=r["title"],
            error=r["error"],
            http_status=r["http_status"],
            checked_at=_when(r["checked_at"]),
        )
        for r in db.execute(
            "SELECT s.mac, COALESCE(s.ip, d.ip) AS ip, d.alias_name, d.hostname, s.port, "
            "s.scheme, s.title, s.error, s.http_status, s.checked_at FROM services s "
            "JOIN devices d ON d.mac = s.mac WHERE s.reachable = 0 AND d.online = 1 "
            "ORDER BY d.ip, s.port"
        )
    )


def _discovery_facts(db: sqlite3.Connection) -> dict[str, dict[str, dict[str, Any]]]:
    facts: dict[str, dict[str, dict[str, Any]]] = {}
    for r in db.execute("SELECT mac, source, value FROM discovery"):
        facts.setdefault(str(r["mac"]), {})[str(r["source"])] = _json(r["value"])
    return facts


def _presence(db: sqlite3.Connection, start: int, sweeps: int) -> dict[str, int]:
    """Sweeps each MAC was seen in, since ``start`` (nothing to count without sweeps)."""
    if not sweeps:
        return {}
    found = db.execute(
        "SELECT mac, COUNT(*) AS n FROM presence WHERE t >= ? GROUP BY mac", (start,)
    )
    return {str(r["mac"]): int(r["n"]) for r in found}


def _last_sweep(meta: dict[str, str], newest: object, now: datetime) -> datetime | None:
    recorded = _when(meta.get("last_discover"))
    if recorded is not None or not newest:
        return recorded
    return datetime.fromtimestamp(int(str(newest)), now.tzinfo)


def _gateway_device(
    devices: dict[str, DeviceFact], facts: dict[str, dict[str, dict[str, Any]]]
) -> DeviceFact | None:
    for mac, found in facts.items():
        if mac in devices and found.get("net", {}).get("gateway"):
            return devices[mac]
    return None


def _mesh_nodes(
    devices: dict[str, DeviceFact], facts: dict[str, dict[str, dict[str, Any]]]
) -> tuple[MeshNodeFact, ...]:
    return tuple(
        _mesh_node(devices[mac], found)
        for mac, found in sorted(facts.items())
        if mac in devices and "miwifi_info" in found
    )


def _always_on(devices: dict[str, DeviceFact], sweeps: int) -> tuple[DeviceFact, ...]:
    """Devices in nearly every sweep of the window (needs enough sweeps to mean anything)."""
    if sweeps < ALWAYS_ON_MIN_SWEEPS:
        return ()
    return tuple(
        d for d in devices.values() if d.presence is not None and d.presence >= ALWAYS_ON_SHARE
    )


def _read(
    db: sqlite3.Connection, path: str, now: datetime, window: timedelta, gateway_ip: str | None
) -> InventoryFacts:
    meta = {str(r["key"]): str(r["value"]) for r in db.execute("SELECT key, value FROM meta")}
    start = int((now - window).timestamp())
    sweeps = int(db.execute("SELECT COUNT(*) FROM sweeps WHERE t >= ?", (start,)).fetchone()[0])
    newest = db.execute("SELECT MAX(t) FROM sweeps").fetchone()[0]
    seen = _presence(db, start, sweeps)
    rows = {str(r["mac"]): r for r in db.execute("SELECT * FROM devices")}
    devices = {mac: _device(row, seen, sweeps) for mac, row in rows.items()}
    facts = _discovery_facts(db)
    gateway = _gateway_device(devices, facts)
    addresses = {a for a in (gateway_ip, gateway.ip if gateway else None) if a}
    return InventoryFacts(
        path=path,
        last_sweep=_last_sweep(meta, newest, now),
        last_poll=_when(meta.get("last_poll")),
        sweeps_in_window=sweeps,
        router={k: meta.get(f"router.{k}") for k in ("driver", "model", "host")},
        gateway=gateway,
        mesh_nodes=_mesh_nodes(devices, facts),
        always_on=_always_on(devices, sweeps),
        holders=_holders(db, rows, addresses),
        down_services=_down_services(db),
    )


def _mesh_node(dev: DeviceFact, facts: dict[str, dict[str, Any]]) -> MeshNodeFact:
    info = facts.get("miwifi_info", {})
    topo = facts.get("miwifi_topo", {})
    ap = str(info.get("wifi_ap", ""))
    root = topo.get("root") if "root" in topo else info.get("mesh_root")
    return MeshNodeFact(
        mac=dev.mac,
        ip=dev.ip or topo.get("ip"),
        name=info.get("routername") or topo.get("name") or dev.name,
        location=topo.get("locale"),
        model=info.get("display_name") or info.get("model"),
        rom=info.get("romversion"),
        ap_mode=None if ap == "" else ap == "1",
        root=None if root is None else bool(root),
        online=dev.online,
        last_seen=dev.last_seen,
    )
