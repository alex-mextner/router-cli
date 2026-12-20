"""rows — what was asked and what was known, joined into one row per node.

A node that answers gets its identity, mode and role from its own answers. A node that does
not is still a row: its identity comes from the inventory (starred in the table), its last
sighting too, and the kernel's ARP state for its address says whether the host is on the LAN
at all. A box that answers at the address of a known node with a MAC that is none of that
node's is a new node, and the known one is reported silent (its address changed hands).

``build_rows`` returns :class:`Row` objects: a ``MeshNode`` plus what the findings need and
the report omits.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .model import (
    INFERRED,
    AdminFacts,
    InitInfo,
    KnownNode,
    KnownNodes,
    MeshNode,
    Topology,
    Verdict,
    age_s,
    derive_mode,
    derive_role,
    iso,
    near_mac,
    present,
)

if TYPE_CHECKING:
    from ..lan.sweep import Neighbor

DEAD_ARP_STATES = frozenset({"FAILED", "INCOMPLETE"})
_STRENGTH_RANK = {"facts": 0, "configured": 1, "name": 2, "reservation": 3}
_NOBODY = KnownNode(basis="", strength="")  # stands in for "nothing is known": every field empty


@dataclass
class NodeProbe:
    """What asking one address produced. ``state``: ``online`` (init_info is a Xiaomi
    router's), ``unreachable`` or ``not-xiaomi``. ``url`` is the init_info URL that was asked,
    for the evidence."""

    host: str
    url: str
    state: str = "unreachable"
    init: InitInfo | None = None
    topo: Topology | None = None
    error: str | None = None
    lan_mac: str | None = None
    uptime_s: int | None = None
    admin: AdminFacts | None = None
    admin_state: str = "off"  # off | skipped | failed | read, as MeshNode.admin
    notes: list[str] = field(default_factory=list)
    elapsed: float = 0.0


@dataclass
class Row:
    """A row under construction: the node, plus what the findings need and the report omits."""

    node: MeshNode
    known: KnownNode | None = None
    probe: NodeProbe | None = None
    neighbor: Neighbor | None = None
    info: InitInfo | None = None
    topo: Topology | None = None
    listed_by: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    other_mac: str | None = None  # the MAC that answers now at this known node's address
    moved_to: str | None = None  # where the neighbour table has this node's MAC instead


def label(n: MeshNode) -> str:
    where = n.ip or n.mac or "?"
    return f"{where} ({n.name})" if n.name and n.ip else where


def arp_alive(nb: Neighbor | None) -> bool:
    """The kernel resolved the address to a hardware address: the host is on this LAN."""
    return nb is not None and nb.mac is not None and nb.state not in DEAD_ARP_STATES


def arp_line(ip: str | None, nb: Neighbor | None) -> str | None:
    if nb is None:
        return None
    if not arp_alive(nb):
        return (
            f"ARP: {ip} did not resolve to a hardware address ({nb.state}): nothing on this "
            "LAN segment answers for it"
        )
    return f"ARP: {ip} is at {nb.mac} ({nb.state}): the host is on this LAN"


def stored_mode(k: KnownNode | None) -> Verdict:
    if k is None or k.ap is None:
        return Verdict("unknown", INFERRED, ["no stored wifi_ap flag"])
    word = "ap" if k.ap else "router"
    return Verdict(word, INFERRED, [f"inventory: init_info wifi_ap={int(k.ap)}, read {k.facts_at}"])


def stored_role(k: KnownNode | None) -> Verdict:
    if k is None or k.role is None:
        return Verdict("unknown", INFERRED, ["no stored role"])
    return Verdict(
        k.role, INFERRED, [f"inventory: topo_graph mode={k.topo_mode}, read {k.facts_at}"]
    )


def match_known(candidates: list[KnownNode], mac: str | None) -> KnownNode | None:
    """The known node the box at this address is: same MAC, else a MAC of the same box, else
    a node known by address only. Without a MAC the address is all there is."""
    if mac is None:
        return candidates[0] if candidates else None
    for k in candidates:
        if k.mac == mac:
            return k
    for k in candidates:
        if k.mac and near_mac(k.mac, mac):
            return k
    return next((k for k in candidates if k.mac is None), None)


def live_row(
    host: str,
    probe: NodeProbe,
    known: KnownNode | None,
    mac: str | None,
    basis: str,
    nb: Neighbor | None,
    now: float,
) -> Row:
    info, topo = probe.init, probe.topo
    assert info is not None  # state "online" means init_info parsed
    mode, role = derive_mode(info, topo, probe.admin), derive_role(info, topo)
    k = known or _NOBODY
    admin = probe.admin or AdminFacts()
    node = MeshNode(
        ip=host,
        mac=mac or k.mac,
        state="online",
        reachable=True,
        basis=k.basis or basis,
        identity_from="live",
        in_inventory=k.basis == "inventory",
        model=info.model,
        hardware=info.hardware,
        display_name=info.display_name,
        rom=info.rom,
        region=info.region,
        country=info.country,
        name=info.name or (topo.name if topo else None),
        placement=topo.placement if topo else None,
        mode=mode.value,
        mode_confidence=mode.confidence,
        role=role.value,
        role_confidence=role.confidence,
        topo_mode=topo.mode if topo else None,
        initialized=info.initialized,
        clients=topo.clients if topo else None,
        uptime_s=probe.uptime_s,
        booted_at=iso(now - probe.uptime_s) if probe.uptime_s is not None else None,
        admin=probe.admin_state,
        netmode=admin.netmode,
        lan_ip=admin.lan_ip,
        dhcp_server=admin.dhcp_server,
        last_seen=iso(now),
        last_seen_source="probe",
        last_seen_age_s=0,
        evidence=[*mode.evidence, *role.evidence, *probe.notes],
    )
    return Row(node, known, probe, nb, info, topo)


def silent_row(
    now: float,
    host: str | None,
    probe: NodeProbe | None,
    known: KnownNode | None,
    basis: str,
    nb: Neighbor | None,
    error: str | None = None,
    other_mac: str | None = None,
) -> Row:
    """A node that did not answer: identity, role and last sighting come from the inventory."""
    k = known or _NOBODY
    mode, role = stored_mode(known), stored_role(known)
    node = MeshNode(
        ip=host,
        mac=k.mac,
        state=probe.state if probe else "unreachable",
        reachable=False,
        basis=k.basis or basis,
        identity_from="inventory" if k.strength == "facts" else "guess",
        in_inventory=k.basis == "inventory",
        model=k.model,
        hardware=k.hardware,
        display_name=k.display_name,
        rom=k.rom,
        name=k.name,
        placement=k.placement,
        mode=mode.value,
        mode_confidence=mode.confidence,
        role=role.value,
        role_confidence=role.confidence,
        topo_mode=k.topo_mode,
        clients=k.clients,
        last_seen=k.last_seen,
        last_seen_source="inventory" if k.last_seen else None,
        last_seen_age_s=age_s(now, k.last_seen),
        error=error or (probe.error if probe else None) or "no address is known for this node",
        evidence=present(arp_line(host, nb)),
    )
    return Row(node, known, probe, nb, other_mac=other_mac)


# ── all the rows ─────────────────────────────────────────────────────────────
def _known_by_host(known: KnownNodes) -> dict[str, list[KnownNode]]:
    by_host: dict[str, list[KnownNode]] = {}
    for k in sorted(known.nodes, key=lambda k: _STRENGTH_RANK.get(k.strength, 9)):
        if k.ip:
            by_host.setdefault(k.ip, []).append(k)
    return by_host


def _answered(
    host: str,
    probe: NodeProbe,
    candidates: list[KnownNode],
    basis: str,
    nb: Neighbor | None,
    now: float,
) -> list[Row]:
    """A Xiaomi router answered at ``host``: its row, and a silent row for every known node
    of that address whose MAC the answering box is not."""
    mac = probe.lan_mac or (nb.mac if nb is not None and nb.mac else None)
    match = match_known(candidates, mac)
    rows = [live_row(host, probe, match, mac, basis, nb, now)]
    if match is None and mac is not None:  # another box answers at a known address
        reason = f"its address now answers as {mac}"
        rows += [
            silent_row(now, host, None, k, basis, nb, reason, mac) for k in candidates if k.mac
        ]
    return rows


def _silent(
    host: str,
    probe: NodeProbe,
    candidates: list[KnownNode],
    basis: str,
    nb: Neighbor | None,
    now: float,
) -> list[Row]:
    options: list[KnownNode | None] = [*candidates] if candidates else [None]
    rows: list[Row] = []
    for option in options:
        if probe.state == "not-xiaomi" and option and option.strength == "reservation":
            continue  # a reserved Xiaomi-OUI device that is no router: not a node
        rows.append(silent_row(now, host, probe, option, basis, nb))
    return rows


def _flag_moved(rows: list[Row], neighbors: Mapping[str, Neighbor]) -> None:
    """A silent node whose MAC the neighbour table has at another address probably moved."""
    alive_at = {nb.mac: ip for ip, nb in neighbors.items() if nb.mac and arp_alive(nb)}
    for row in rows:
        there = alive_at.get(row.node.mac or "")
        if not row.node.reachable and there and there != row.node.ip:
            row.moved_to = there


def build_rows(
    known: KnownNodes,
    probes: Mapping[str, NodeProbe],
    basis_of: Mapping[str, str],
    neighbors: Mapping[str, Neighbor],
    now: float,
) -> list[Row]:
    by_host = _known_by_host(known)
    rows: list[Row] = []
    for host, probe in probes.items():
        nb, basis = neighbors.get(host), basis_of.get(host, "address")
        candidates = by_host.get(host, [])
        if probe.state == "online":
            rows += _answered(host, probe, candidates, basis, nb, now)
        else:
            rows += _silent(host, probe, candidates, basis, nb, now)
    rows += [silent_row(now, None, None, k, k.basis, None) for k in known.nodes if not k.ip]
    _flag_moved(rows, neighbors)
    return rows


# ── who lists whom ───────────────────────────────────────────────────────────
def _leaf_is(leaf: dict[str, Any], node: MeshNode) -> bool:
    """The root's satellite entry is this node: same address, or (for a node that answered)
    the same router name."""
    if leaf.get("ip") is not None and leaf.get("ip") == node.ip:
        return True
    return node.reachable and leaf.get("name") is not None and leaf.get("name") == node.name


def _leafs(row: Row) -> list[dict[str, Any]]:
    """The satellites a reachable root lists (a satellite's own topology lists none)."""
    return row.topo.leafs if row.node.reachable and row.topo is not None else []


def list_satellites(rows: list[Row]) -> None:
    """Note on every row which reachable root lists it as a satellite (by address, or by the
    name the root and the node agree on)."""
    for root in rows:
        for leaf in _leafs(root):
            for row in rows:
                if row is not root and _leaf_is(leaf, row.node):
                    row.listed_by.append((label(root.node), leaf))
