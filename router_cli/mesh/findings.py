"""findings — rows -> ranked findings, each with evidence, a confidence and a next check.

A finding is a claim plus the proof for it: ``CONFIRMED`` when what it says was read from an
answer or a table, ``INFERRED`` when it is concluded from what was read and could have
another cause; ``next_check`` is the cheapest way to settle it. ``assess`` returns them most
urgent first (severity, then a fixed order of kinds, then address).

The kinds (``code``): ``node_unreachable``, ``address_not_xiaomi``, ``node_router_mode``,
``node_factory_defaults``, ``node_dhcp_server``, ``factory_subnet_seen``, ``two_roots``,
``child_without_root``, ``child_not_in_root_topology``, ``node_role_changed``,
``node_renamed``, ``rom_changed``, ``rom_mismatch``.
"""

from __future__ import annotations

from ..durations import human_duration
from .model import (
    CONFIRMED,
    FACTORY_GATEWAY,
    FACTORY_SUBNET,
    INFERRED,
    SEVERITIES,
    AdminFacts,
    FactorySighting,
    KnownNode,
    KnownNodes,
    MeshFinding,
    MeshNode,
    age,
    age_s,
    derive_mode,
    derive_role,
    in_factory_subnet,
    present,
    when,
)
from .rows import Row, arp_alive, arp_line, label

STALE_INVENTORY_S = 86400  # an inventory older than a day says little about "now"
_CODES = (
    "node_unreachable",
    "address_not_xiaomi",
    "node_router_mode",
    "node_factory_defaults",
    "node_dhcp_server",
    "factory_subnet_seen",
    "two_roots",
    "child_without_root",
    "child_not_in_root_topology",
    "node_role_changed",
    "node_renamed",
    "rom_changed",
    "rom_mismatch",
)


def _where(n: MeshNode) -> str:
    return n.ip or n.mac or "?"


# ── a node that does not answer ──────────────────────────────────────────────
def inventory_lines(n: MeshNode, k: KnownNode | None, known: KnownNodes, now: float) -> list[str]:
    """What the inventory remembers of a node, and how old the inventory itself is."""
    if k is None:
        return []
    out: list[str] = []
    ago = age(now, k.last_seen)
    if k.last_seen:
        seen = f"inventory: last seen {k.last_seen} at {k.last_seen_ip or n.ip}"
        out.append(seen + (f" ({ago} ago)" if ago else ""))
    stale = age_s(now, known.last_discover)
    if stale is not None and stale > STALE_INVENTORY_S:
        out.append(
            f"the inventory itself has not been refreshed since {known.last_discover} "
            f"({human_duration(stale, units=1)} ago): that is when it last looked, "
            "not when the node went silent"
        )
    out += when(bool(k.reserved_ip), f"inventory: DHCP-reserved {k.reserved_ip}")
    if k.strength == "facts" and (k.name or k.role or k.rom):
        out.append(
            f"last known as {k.name!r}, {k.role or 'role unknown'}, {k.hardware or '?'} ROM "
            f"{k.rom or '?'}, placement {k.placement!r} (inventory, read {k.facts_at})"
        )
    out += when(k.clients is not None, f"{k.clients} client(s) on it at the last topology snapshot")
    return out


def _listed_lines(row: Row) -> list[str]:
    lines = []
    for root_label, leaf in row.listed_by:
        clients = leaf.get("clients")
        shown = "?" if clients is None else clients
        lines.append(
            f"{root_label} lists it as a satellite ({leaf.get('link_type') or 'unknown'} "
            f"backhaul, {shown} client(s))"
        )
    return lines


def _why_silent(row: Row) -> list[str]:
    n, probe = row.node, row.probe
    if row.other_mac:
        return [f"its address {n.ip} now answers as a different Xiaomi device ({row.other_mac})"]
    if probe is not None and probe.error and n.ip:
        return [f"GET {probe.url} failed: {probe.error} ({probe.elapsed:.1f} s)"]
    if n.ip is None:
        return ["no address is known for this node (the inventory has none)"]
    return []


def _silence_evidence(row: Row, known: KnownNodes, now: float) -> list[str]:
    n = row.node
    lines = _why_silent(row)
    lines += present(arp_line(n.ip, row.neighbor))
    lines += when(
        row.moved_to is not None,
        f"ARP: its MAC {n.mac} is at {row.moved_to} now: the node probably took a new address",
    )
    lines += when(
        in_factory_subnet(n.ip),
        f"{n.ip} is in Xiaomi's factory subnet {FACTORY_SUBNET}: a node there is in router "
        "mode and not on this machine's LAN",
    )
    return lines + inventory_lines(n, row.known, known, now) + _listed_lines(row)


def _is_guess(row: Row) -> bool:
    k = row.known
    return row.node.identity_from == "guess" and k is not None and k.strength == "reservation"


def _silence_title(row: Row) -> tuple[str, str]:
    n = row.node
    word = "root" if n.role == "root" else "node"
    name = label(n)
    if arp_alive(row.neighbor):
        return (
            f"Mesh {word} {name} answers ARP but not HTTP",
            f"`curl -sI http://{n.ip}/`: the node is on the LAN but its web server is silent "
            "(still booting, hung, or updating its ROM); power-cycle it if that lasts",
        )
    if row.moved_to:
        return (
            f"Mesh {word} {name} is unreachable at {n.ip}",
            f"`router mesh --node {row.moved_to}`: the kernel's ARP table has its MAC there now; "
            "then `router discover` to update the inventory",
        )
    return (
        f"Mesh {word} {name} is unreachable",
        f"`ping -c 3 {n.ip}; ip neigh show {n.ip}` (FAILED = nothing on this LAN answers); "
        "if the default gateway answers but the node does not, check its power and "
        "Ethernet, then `router discover` to re-learn it",
    )


def _guess_finding(row: Row, evidence: list[str]) -> MeshFinding:
    n = row.node
    evidence = [
        *evidence,
        "identified only by a Xiaomi OUI and a DHCP reservation: no stored init_info, "
        "and its name is not a Xiaomi router's",
    ]
    return MeshFinding(
        "node_unreachable",
        "info",
        f"Xiaomi device {label(n)} (DHCP-reserved) does not answer: is it a mesh node?",
        evidence,
        INFERRED,
        f"`router scan --ip {n.ip}` shows whether it has a web UI; if it is a router or mesh "
        "node, `router discover` will learn it once it is on",
        [_where(n)],
    )


def unreachable_finding(row: Row, known: KnownNodes, now: float) -> MeshFinding:
    evidence = _silence_evidence(row, known, now)
    if _is_guess(row):
        return _guess_finding(row, evidence)
    title, check = _silence_title(row)
    severity = "critical" if row.node.role == "root" else "warning"
    return MeshFinding(
        "node_unreachable", severity, title, evidence, CONFIRMED, check, [_where(row.node)]
    )


def not_xiaomi_finding(row: Row, known: KnownNodes, now: float) -> MeshFinding:
    n, probe = row.node, row.probe
    assert probe is not None  # a not-xiaomi row comes from a probe
    evidence = [f"GET {probe.url}: {n.error}", *inventory_lines(n, row.known, known, now)]
    return MeshFinding(
        "address_not_xiaomi",
        "warning",
        f"{n.ip} no longer answers as a Xiaomi router" + (f" (was {n.name})" if n.name else ""),
        evidence,
        INFERRED,
        f"`curl -s {probe.url}`: if another device took the address, `router discover` "
        "re-learns the node; if it is the same box its firmware answers differently",
        [_where(n)],
    )


# ── a node that answers ──────────────────────────────────────────────────────
def _is_gateway(row: Row, gateway: str | None) -> bool:
    if gateway is None:
        return False
    return gateway in (row.node.ip, row.topo.ip if row.topo else None)


def _router_mode(row: Row, gateway: str | None) -> MeshFinding:
    n, info = row.node, row.info
    internet = info.internet if info is not None else None
    unset = info is not None and info.initialized is False
    admin = _admin(row)
    evidence = list(derive_mode(info, row.topo, admin).evidence)
    evidence += when(
        unset, "init_info inited=0: the setup wizard never finished (factory defaults)"
    )
    evidence.append(
        f"in router mode a Xiaomi node runs NAT and its own DHCP server (factory LAN "
        f"{FACTORY_SUBNET}, itself at {FACTORY_GATEWAY}): clients that join its Wi-Fi get a "
        "lease from it, not from this network's DHCP server"
    )
    evidence += _admin_lines(admin)
    evidence += when(
        internet is False,
        "init_info connect=0: it reports no internet, so those clients get a lease "
        "and no route out",
    )
    if internet is True and _is_gateway(row, gateway):
        evidence.append("it is this machine's default gateway and reports internet (connect=1)")
        return MeshFinding(
            "node_router_mode",
            "info",
            f"Xiaomi node {label(n)} is this network's router (router mode)",
            evidence,
            n.mode_confidence,
            "nothing to fix unless it is meant to be a bridged access point",
            [_where(n)],
        )
    return MeshFinding(
        "node_router_mode",
        "critical",
        f"Xiaomi node {label(n)} is in router mode, not bridged: a second DHCP server",
        evidence,
        n.mode_confidence,
        f"switch it to wired access-point (bridge) mode in the Xiaomi Home app or at "
        f"http://{n.ip}/, then run `router mesh` again; unplug it until then to stop its DHCP "
        "leases",
        [_where(n)],
    )


def _factory_defaults(row: Row) -> MeshFinding:
    n = row.node
    return MeshFinding(
        "node_factory_defaults",
        "warning",
        f"Mesh node {label(n)} is at factory defaults (the setup wizard never finished)",
        [
            "init_info inited=0",
            f"an unconfigured Xiaomi node serves DHCP on the factory subnet {FACTORY_SUBNET} "
            "until it is set up",
            *n.evidence,
        ],
        INFERRED,
        f"finish its setup in the Xiaomi Home app (bridge mode), or open http://{n.ip}/",
        [_where(n)],
    )


def _admin(row: Row) -> AdminFacts | None:
    return row.probe.admin if row.probe is not None else None


def _admin_lines(admin: AdminFacts | None) -> list[str]:
    """What the node's own admin API said about its LAN and DHCP server."""
    if admin is None:
        return []
    lines = []
    if admin.lan_ip:
        factory = " (inside the factory subnet)" if in_factory_subnet(admin.lan_ip) else ""
        lines.append(f"admin API {admin.lan_ip_from}: the node's own LAN address{factory}")
    if admin.dhcp_server is not None:
        state = "ON" if admin.dhcp_server else "off"
        lines.append(f"admin API {admin.dhcp_from}: its DHCP server is {state}")
    return lines


def _dhcp_on_bridge(row: Row) -> MeshFinding:
    n = row.node
    return MeshFinding(
        "node_dhcp_server",
        "warning",
        f"Mesh node {label(n)} is bridged (access-point mode) but its DHCP server is on",
        [
            *_admin_lines(_admin(row)),
            "a bridged node leaves DHCP to the network's own server: with two, a client can "
            "get a lease that names the wrong gateway",
        ],
        INFERRED,
        f"open http://{n.ip}/ (Settings, LAN) or the Xiaomi Home app and switch its DHCP "
        "server off, then run `router mesh` again",
        [_where(n)],
    )


def mode_findings(row: Row, gateway: str | None) -> list[MeshFinding]:
    n = row.node
    if n.mode == "router":
        found = [_router_mode(row, gateway)]
    elif row.info is not None and row.info.initialized is False:
        found = [_factory_defaults(row)]
    else:
        found = []
    return found + ([_dhcp_on_bridge(row)] if n.mode == "ap" and n.dhcp_server else [])


# ── the factory subnet ───────────────────────────────────────────────────────
def _sighting_line(s: FactorySighting) -> str:
    who = s.name or s.vendor or "unnamed"
    now_word = ", online now" if s.online else ""
    return (
        f"{s.ip}: {s.mac} ({who}), first {s.first_seen or '?'}, last {s.last_seen or '?'}{now_word}"
    )


def factory_subnet_findings(known: KnownNodes) -> list[MeshFinding]:
    sightings = known.factory_sightings
    if not sightings:
        return []
    evidence = [
        f"{len(sightings)} address(es) of {FACTORY_SUBNET} in the inventory, none of them on "
        "this network's own subnet"
    ]
    evidence += [_sighting_line(s) for s in sightings[:6]]
    evidence += when(len(sightings) > 6, f"... and {len(sightings) - 6} more")
    evidence += when(
        any(s.ip == FACTORY_GATEWAY for s in sightings),
        f"{FACTORY_GATEWAY} is Xiaomi's factory gateway: a node in router mode answered there",
    )
    return [
        MeshFinding(
            "factory_subnet_seen",
            "critical" if any(s.online for s in sightings) else "warning",
            f"Devices were seen on the Xiaomi factory subnet {FACTORY_SUBNET}",
            evidence,
            INFERRED,
            f"`ip neigh show | grep 192.168.31.` and the DHCP server's lease log show who is "
            f"handing out {FACTORY_SUBNET}; then put that node in bridge mode",
            sorted({s.ip for s in sightings}),
        )
    ]


# ── roots and satellites ─────────────────────────────────────────────────────
def _role_evidence(row: Row) -> str:
    return "; ".join(derive_role(row.info, row.topo).evidence)


def _two_roots(roots: list[Row]) -> MeshFinding:
    ssids = {r.topo.ssid for r in roots if r.topo and r.topo.ssid}
    evidence = [f"{label(r.node)}: {_role_evidence(r)}" for r in roots]
    evidence += when(
        len(ssids) == 1,
        f"they advertise the same Wi-Fi network {next(iter(ssids), '')!r} as separate meshes: "
        "a client roaming between them changes bridge and DHCP domain",
    )
    sure = all(r.node.role_confidence == CONFIRMED for r in roots)
    return MeshFinding(
        "two_roots",
        "warning",
        f"{len(roots)} mesh roots answer on this LAN",
        evidence,
        CONFIRMED if sure else INFERRED,
        "keep one root: reset the extra node and re-add it as a satellite in the Xiaomi "
        "Home app, then `router mesh` should show one root",
        [_where(r.node) for r in roots],
    )


def _orphans(children: list[Row], rows: list[Row]) -> MeshFinding:
    lost = [r for r in rows if r.node.role == "root" and not r.node.reachable]
    evidence = [f"{label(c.node)}: {_role_evidence(c)}" for c in children]
    if lost:
        evidence += [f"its root {label(r.node)} is unreachable ({r.node.error})" for r in lost]
        check = (
            "bring the root back first (see its unreachable finding); until then the "
            "satellite serves its Wi-Fi alone, without roaming"
        )
    else:
        evidence.append(
            "no node known to this machine reports the root role: the root is not in the "
            "inventory or was not named"
        )
        check = "name the root with `router mesh --node <address>`, or run `router discover`"
    title = (
        f"Mesh satellite {label(children[0].node)} has no reachable root"
        if len(children) == 1
        else f"{len(children)} satellites have no reachable root"
    )
    return MeshFinding(
        "child_without_root",
        "warning" if lost else "info",
        title,
        evidence,
        INFERRED,
        check,
        [_where(c.node) for c in children],
    )


def _lists_line(root: Row) -> str:
    leaves = [
        f"{leaf.get('ip')} ({leaf.get('name')})" for leaf in (root.topo.leafs if root.topo else [])
    ]
    return f"{label(root.node)} lists: {', '.join(leaves) or 'no satellites'}"


def _unlisted(child: Row, roots: list[Row]) -> MeshFinding:
    evidence = [_lists_line(r) for r in roots]
    evidence.append(f"{label(child.node)} says it is a satellite: {_role_evidence(child)}")
    title = (
        f"Root {label(roots[0].node)} does not list {label(child.node)} as its satellite"
        if len(roots) == 1
        else f"No root lists {label(child.node)} as its satellite"
    )
    return MeshFinding(
        "child_not_in_root_topology",
        "warning",
        title,
        evidence,
        INFERRED,
        "it may belong to another mesh or have lost its root: compare the node list in "
        "the Xiaomi Home app, then `router mesh` again",
        [_where(child.node)],
    )


def _live_with_role(rows: list[Row], role: str) -> list[Row]:
    return [r for r in rows if r.node.reachable and r.node.role == role]


def _unlisted_children(children: list[Row], roots: list[Row]) -> list[MeshFinding]:
    """Satellites that answer, while a root answers too, but that no root lists."""
    if not roots:
        return []
    return [_unlisted(child, roots) for child in children if not child.listed_by]


def role_findings(rows: list[Row]) -> list[MeshFinding]:
    roots, children = _live_with_role(rows, "root"), _live_with_role(rows, "child")
    found = [_two_roots(roots)] if len(roots) >= 2 else []
    found += [_orphans(children, rows)] if children and not roots else []
    return found + _unlisted_children(children, roots)


# ── a node that is not what the inventory remembers ──────────────────────────
def _renamed(row: Row, k: KnownNode) -> MeshFinding | None:
    n = row.node
    changed: list[str] = []
    evidence: list[str] = []
    reset = False
    if k.name and n.name and k.name != n.name:
        changed.append("name")
        evidence.append(f"name: {k.name!r} (inventory) -> {n.name!r} (init_info routername)")
    if k.placement and n.placement and k.placement != n.placement:
        changed.append("placement")
        evidence.append(f"placement: {k.placement!r} (inventory) -> {n.placement!r} (topo_graph)")
        reset = n.placement.lower() == "default"
    if not changed:
        return None
    check = (
        "if you did not rename it, the node was probably reset and re-added to the mesh "
        "(a reset puts the placement back to 'default'): check the node list in the "
        "Xiaomi Home app; `router discover` refreshes the inventory"
        if reset
        else "`router discover` refreshes the inventory with its new name"
    )
    return MeshFinding(
        "node_renamed",
        "warning" if reset else "info",
        f"Mesh node {label(n)} changed since the inventory: {' and '.join(changed)}",
        [*evidence, f"the inventory read these on {k.facts_at}"],
        CONFIRMED,
        check,
        [_where(n)],
    )


def _role_flip(row: Row, k: KnownNode) -> MeshFinding | None:
    n = row.node
    roles = ("root", "child")
    if k.role not in roles or n.role not in roles or k.role == n.role:
        return None
    return MeshFinding(
        "node_role_changed",
        "warning",
        f"Mesh node {label(n)} was a {k.role}, now answers as a {n.role}",
        [
            f"inventory: {k.role} (topo_graph mode={k.topo_mode}, read {k.facts_at})",
            f"now: {n.role}: {'; '.join(n.evidence)}",
        ],
        n.role_confidence,
        "a satellite that became a root was probably reset and now runs a mesh of its own; "
        "re-add it as a satellite in the Xiaomi Home app",
        [_where(n)],
    )


def _rom_changed(row: Row, k: KnownNode) -> MeshFinding | None:
    n = row.node
    if not (k.rom and n.rom) or k.rom == n.rom:
        return None
    return MeshFinding(
        "rom_changed",
        "info",
        f"Mesh node {label(n)} runs ROM {n.rom} (the inventory had {k.rom})",
        [f"init_info romversion {n.rom}; the inventory stored {k.rom} on {k.facts_at}"],
        CONFIRMED,
        "compare every node's ROM with `router mesh`; a node that went silent right after "
        "a ROM update may have failed to boot it",
        [_where(n)],
    )


def change_findings(row: Row) -> list[MeshFinding]:
    """A reachable node compared with what the inventory stored of it."""
    k = row.known
    if k is None or k.strength != "facts" or row.info is None:
        return []
    found = [_renamed(row, k), _role_flip(row, k), _rom_changed(row, k)]
    return [f for f in found if f is not None]


def rom_mismatch_findings(rows: list[Row]) -> list[MeshFinding]:
    live = [r.node for r in rows if r.node.reachable and r.node.rom]
    if len({n.rom for n in live}) < 2:
        return []
    return [
        MeshFinding(
            "rom_mismatch",
            "info",
            "Mesh nodes run different ROM versions",
            [f"{label(n)}: ROM {n.rom}" for n in live],
            CONFIRMED,
            "update the older node(s) from the Xiaomi Home app so the whole mesh runs one ROM",
            [_where(n) for n in live],
        )
    ]


# ── all of it ────────────────────────────────────────────────────────────────
def _row_findings(
    row: Row, known: KnownNodes, gateway: str | None, now: float
) -> list[MeshFinding]:
    if row.node.state == "unreachable":
        return [unreachable_finding(row, known, now)]
    if row.node.state == "not-xiaomi":
        return [not_xiaomi_finding(row, known, now)]
    return [*mode_findings(row, gateway), *change_findings(row)]


def assess(
    rows: list[Row], known: KnownNodes, gateway: str | None, now: float
) -> list[MeshFinding]:
    """Every finding for these rows, most urgent first."""
    out: list[MeshFinding] = []
    for row in rows:
        out += _row_findings(row, known, gateway, now)
    out += factory_subnet_findings(known)
    out += role_findings(rows)
    out += rom_mismatch_findings(rows)
    out.sort(
        key=lambda f: (SEVERITIES.index(f.severity), _CODES.index(f.code), f.nodes[:1], f.title)
    )
    return out
