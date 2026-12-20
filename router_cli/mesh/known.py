"""known — the Xiaomi nodes the inventory and the stored logins know before anything is asked.

``known_mesh_nodes`` is read-only: no inventory database means no inventory knowledge (and no
file is created), an unreadable one is a note on the result and not a crash. Who counts as a
node, strongest first: a device with a stored ``miwifi_info`` / ``miwifi_topo`` (a past probe
proved it) or that the Xiaomi router lists as a mesh node; a stored Xiaomi login; a device
named like one (``MiWiFi-RD28-srv``); a Xiaomi OUI with a DHCP reservation (only a guess). A
Xiaomi OUI alone is a phone or a vacuum and is never a candidate.

Also here: what the inventory saw on the Xiaomi factory subnet, which a node in router mode
leaves behind.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import TYPE_CHECKING, Any

from .._errors import RouterCliError
from .model import (
    HOST_RE,
    FactorySighting,
    KnownNode,
    KnownNodes,
    addr,
    age_s,
    flag,
    in_factory_subnet,
    text,
    whole,
)

if TYPE_CHECKING:
    from ..inventory import Inventory

# How the firmware names itself: "MiWiFi-RD28-srv" (DHCP), "<hardware>_minet_<suffix>" (the
# default router name), "Xiaomi Mesh ...".
NODE_NAME_RE = re.compile(r"miwifi|minet|mi[-_ ]?router|xiaomi[-_ ]?(mesh|router)", re.IGNORECASE)
FACT_SOURCES = "('miwifi_info', 'miwifi_topo', 'miwifi')"


def known_mesh_nodes(
    inventory: Inventory | None = None,
    *,
    credential_hosts: bool = True,
    now: float | None = None,
) -> KnownNodes:
    """The Xiaomi nodes the local inventory and the stored credentials know, and what the
    inventory saw on the Xiaomi factory subnet. ``inventory`` defaults to the local database,
    when there is one."""
    found = KnownNodes()
    _read_database(inventory, found, time.time() if now is None else now)
    if credential_hosts:
        found.nodes += _credential_nodes(found)
    return found


def _credential_nodes(found: KnownNodes) -> list[KnownNode]:
    """A node per stored Xiaomi login whose address the inventory does not already have."""
    have = {ip for k in found.nodes for ip in (k.ip, k.reserved_ip) if ip}
    return [
        KnownNode(ip=host, basis="credentials", strength="configured")
        for host in _credential_hosts()
        if host not in have
    ]


def _read_database(inventory: Inventory | None, found: KnownNodes, now: float) -> None:
    if inventory is not None:
        _read_inventory(inventory, found, now)
        return
    from ..config import db_path

    path = db_path()
    if not path.exists():
        return
    from ..inventory import Inventory as Database

    try:
        with Database(path) as db:
            _read_inventory(db, found, now)
    except (sqlite3.Error, OSError) as exc:
        found.notes.append(f"the inventory {path} could not be read: {exc}")


def _credential_hosts() -> list[str]:
    from .. import credentials

    try:
        routers = credentials.load_file().get("routers") or {}
    except RouterCliError:
        return []
    hosts = [
        credentials.host_key(host)
        for host, entry in routers.items()
        if isinstance(entry, dict) and entry.get("driver") == "miwifi"
    ]
    return [host for host in hosts if HOST_RE.match(host)]


def _read_inventory(inv: Inventory, found: KnownNodes, now: float) -> None:
    db = inv.db
    found.last_discover = inv.meta("last_discover")
    found.last_poll = inv.meta("last_poll")
    rows = db.execute(
        "SELECT mac, ip, reserved_ip, hostname, vendor, online, first_seen, last_seen FROM devices"
    ).fetchall()
    found.factory_sightings = _factory_sightings(db, rows, now)
    facts, fact_at = _stored_facts(db)
    names = _stored_names(db)
    for row in rows:
        mac = str(row["mac"])
        node = _candidate(row, facts.get(mac, {}), fact_at, names.get(mac, []))
        if node is not None:
            found.nodes.append(node)


def _stored_facts(
    db: sqlite3.Connection,
) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str], str]]:
    facts: dict[str, dict[str, Any]] = {}
    fact_at: dict[tuple[str, str], str] = {}
    for r in db.execute(
        f"SELECT mac, source, value, updated_at FROM discovery WHERE source IN {FACT_SOURCES}"
    ):
        try:
            value = json.loads(r["value"] or "null")
        except ValueError:
            continue
        mac, source = str(r["mac"]), str(r["source"])
        facts.setdefault(mac, {})[source] = value
        if r["updated_at"]:
            fact_at[(mac, source)] = str(r["updated_at"])
    return facts, fact_at


def _stored_names(db: sqlite3.Connection) -> dict[str, list[str]]:
    names: dict[str, list[str]] = {}
    for r in db.execute("SELECT mac, name FROM names"):
        names.setdefault(str(r["mac"]), []).append(str(r["name"]))
    return names


# ── what was seen on the factory subnet ──────────────────────────────────────
class _Sightings:
    """Devices seen at an address of the factory subnet, merged per (MAC, address)."""

    def __init__(self) -> None:
        self.found: dict[tuple[str, str], FactorySighting] = {}

    def note(
        self,
        mac: str,
        ip: str | None,
        first: Any,
        last: Any,
        online: bool,
        vendor: Any = None,
        name: Any = None,
    ) -> None:
        if ip is None or not in_factory_subnet(ip):
            return
        seen = self.found.setdefault((mac, ip), FactorySighting(mac=mac, ip=ip))
        firsts = [t for t in (seen.first_seen, text(first)) if t]
        lasts = [t for t in (seen.last_seen, text(last)) if t]
        seen.first_seen = min(firsts) if firsts else None
        seen.last_seen = max(lasts) if lasts else None
        seen.online = seen.online or online
        seen.vendor = seen.vendor or text(vendor)
        seen.name = seen.name or text(name)


def _factory_sightings(
    db: sqlite3.Connection, rows: list[Any], now: float
) -> list[FactorySighting]:
    from ..inventory import GRACE_S

    sightings = _Sightings()
    for r in rows:
        mac = str(r["mac"])
        seen_s = age_s(now, text(r["last_seen"]))
        fresh = bool(r["online"]) and seen_s is not None and seen_s <= GRACE_S
        first, last, vendor, name = r["first_seen"], r["last_seen"], r["vendor"], r["hostname"]
        sightings.note(mac, addr(r["ip"]), first, last, fresh, vendor, name)
        sightings.note(mac, addr(r["reserved_ip"]), first, last, False, vendor, name)
    for r in db.execute("SELECT mac, ip, first_seen, last_seen FROM ip_history"):
        sightings.note(str(r["mac"]), addr(r["ip"]), r["first_seen"], r["last_seen"], False)
    return sorted(sightings.found.values(), key=lambda s: (s.ip, s.mac))


# ── who is a node ────────────────────────────────────────────────────────────
def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strength(has_facts: bool, hint: str | None, reserved_xiaomi: bool) -> str | None:
    if has_facts:
        return "facts"
    if hint:
        return "name"
    return "reservation" if reserved_xiaomi else None


def _candidate(
    row: Any, facts: dict[str, Any], fact_at: dict[tuple[str, str], str], names: list[str]
) -> KnownNode | None:
    mac = str(row["mac"])
    info, topo = _dict(facts.get("miwifi_info")), _dict(facts.get("miwifi_topo"))
    listed_as_ap = flag(_dict(facts.get("miwifi")).get("is_ap")) is True
    hostname = text(row["hostname"])
    hint = next((n for n in [hostname or "", *names] if n and NODE_NAME_RE.search(n)), None)
    xiaomi = str(row["vendor"] or "").lower().startswith("xiaomi")
    strength = _strength(
        bool(info or topo or listed_as_ap), hint, xiaomi and bool(row["reserved_ip"])
    )
    if strength is None:
        return None
    node = KnownNode(
        ip=addr(row["ip"]) or addr(row["reserved_ip"]) or addr(topo.get("ip")),
        mac=mac,
        strength=strength,
        reserved_ip=addr(row["reserved_ip"]),
        last_seen=text(row["last_seen"]),
        last_seen_ip=addr(row["ip"]),
        facts_at=fact_at.get((mac, "miwifi_info")) or fact_at.get((mac, "miwifi_topo")),
    )
    _apply_facts(node, info, topo)
    if strength != "facts":
        node.name = node.name or hint or hostname
    return node


def _apply_facts(node: KnownNode, info: dict[str, Any], topo: dict[str, Any]) -> None:
    """What the stored init_info and topology say about the node (what discover recorded)."""
    node.name = text(info.get("routername")) or text(topo.get("name"))
    node.placement = text(topo.get("locale"))
    node.model = text(info.get("model"))
    node.hardware = text(info.get("hardware")) or text(topo.get("hardware"))
    node.display_name = text(info.get("display_name"))
    node.rom = text(info.get("romversion"))
    node.topo_mode = whole(topo.get("mode"))
    node.ap = flag(info.get("wifi_ap"))
    node.clients = whole(topo.get("clients"))
    root = node.topo_mode == 2 or whole(info.get("mesh_root")) == 1 or topo.get("root") is True
    node.role = "root" if root else ("child" if node.topo_mode == 3 else None)
