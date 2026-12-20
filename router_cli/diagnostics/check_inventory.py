"""check_inventory — what the local inventory expects, and whether the network agrees.

The inventory remembers the gateway, the Xiaomi mesh nodes and every device that is nearly
always on. Set against what this host sees now (the kernel's neighbour table, the active
probes) it answers:

- ``inventory.stale``         the inventory is old, so what it says about "online" is not news
- ``gateway.swapped``         the gateway's address now answers from another MAC (the ISP box
                              was replaced): the driver and the saved facts may be wrong
- ``mesh.node_unreachable``   a known mesh node does not answer
- ``mesh.node_router_mode``   a mesh node reports router mode, not access-point mode: it runs
                              its own DHCP and NAT
- ``device.expected-offline`` devices seen in nearly every sweep of the week are missing
- ``service.down``            a web service of an online device failed its health check

Mesh and gateway findings from other modules (see ``commands/diagnose.py``) replace the two
inventory-only versions here; each of these carries ``source="inventory"`` so the origin
shows in the report.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from ..durations import human_duration
from .check_reach import ping_text
from .facts import Contributed, Facts, vendor_text
from .findings import CheckStatus, Evidence, Finding, Severity, capped, evidence_at, iso
from .hostnet import UNRESOLVED, Neighbour
from .inventory_facts import InventoryFacts, MeshNodeFact
from .probes import PingStats

STALE_INFO = timedelta(days=1)
STALE_WARNING = timedelta(days=7)
FRESH = timedelta(minutes=30)  # a sweep this recent still says who is online
SOURCE = "inventory"
MAX_LISTED = 8


def check_inventory(
    facts: Facts, contributed: Contributed
) -> tuple[list[CheckStatus], list[Finding]]:
    inv = facts.inventory
    statuses: list[CheckStatus] = []
    findings: list[Finding] = []
    if inv is None:
        detail = facts.inventory_error or "the inventory was not read"
        statuses.append(CheckStatus("inventory", "unavailable", detail))
    else:  # the live parts of the identity and mesh checks still work without a database
        stale_status, stale = _stale(facts, inv)
        statuses.append(stale_status)
        findings += stale
    for part in (_gateway(facts, inv, contributed), _mesh(facts, inv, contributed)):
        statuses += part[0]
        findings += part[1]
    if inv is not None:
        findings += _expected_offline(facts, inv)
        findings += _services(facts, inv)
    return statuses, findings


def inventory_is_fresh(facts: Facts, inv: InventoryFacts | None) -> bool:
    return inv is not None and inv.last_sweep is not None and facts.now - inv.last_sweep <= FRESH


def _seconds(moment: datetime | None) -> str:
    return moment.isoformat(timespec="seconds") if moment else "never"


# ── how old ──────────────────────────────────────────────────────────────────
def _stale(facts: Facts, inv: InventoryFacts) -> tuple[CheckStatus, list[Finding]]:
    if inv.last_sweep is None:
        status = CheckStatus("inventory", "degraded", f"{inv.path}: no sweep was ever recorded")
        return status, [_stale_finding(inv, None)]
    age = facts.now - inv.last_sweep
    detail = f"last sweep {human_duration(age.total_seconds())} ago"
    status = CheckStatus("inventory", "ran" if age <= STALE_INFO else "degraded", detail)
    return status, [_stale_finding(inv, age)] if age > STALE_INFO else []


def _stale_finding(inv: InventoryFacts, age: timedelta | None) -> Finding:
    severity: Severity = "warning" if age is None or age > STALE_WARNING else "info"
    if inv.last_sweep is not None and age is not None:
        text = (
            f"last `router discover` sweep: {_seconds(inv.last_sweep)} "
            f"({human_duration(age.total_seconds())} ago)"
        )
        evidence = evidence_at(inv.last_sweep, text, "inventory")
    else:
        evidence = Evidence(f"{inv.path} holds no sweep", source="inventory")
    return Finding(
        id="inventory.stale",
        severity=severity,
        title="The device inventory is out of date: what it says about who is online is not news",
        evidence=(evidence,),
        confidence="CONFIRMED",
        next_check="run `router discover` once, and keep it fresh with the 5-minute timer "
        "(contrib/systemd)",
        source=SOURCE,
    )


# ── the gateway ──────────────────────────────────────────────────────────────
def _gateway(
    facts: Facts, inv: InventoryFacts | None, contributed: Contributed
) -> tuple[list[CheckStatus], list[Finding]]:
    if contributed.gateway is not None:
        status = CheckStatus("gateway-identity", "ran", "from the inventory's gateway history")
        return [status], contributed.gateway
    if facts.gateway is None:
        return [CheckStatus("gateway-identity", "unavailable", "no default gateway")], []
    current = facts.gateway_mac
    if current is None:
        detail = f"no ARP entry for {facts.gateway} yet; run again after any traffic to it"
        return [CheckStatus("gateway-identity", "degraded", detail)], []
    holders = inv.holders.get(facts.gateway, ()) if inv is not None else ()
    if inv is None or not holders:
        detail = f"{facts.gateway} is {current}; the inventory has no history for it"
        return [CheckStatus("gateway-identity", "ran", detail)], []
    status = CheckStatus(
        "gateway-identity", "ran", f"{len(holders)} earlier holder(s) of the address"
    )
    if any(h.mac == current for h in holders):
        return [status], []
    return [status], [_swap_finding(facts, inv, current)]


def _swap_evidence(facts: Facts, inv: InventoryFacts, current: str) -> list[Evidence]:
    assert facts.gateway is not None
    holders = inv.holders[facts.gateway]
    lines = [
        Evidence(
            f"{facts.gateway} answers ARP from {vendor_text(facts, current)} right now",
            at=iso(facts.now),
            source="ip neigh",
        )
    ]
    for holder in holders[-2:]:
        lines.append(
            Evidence(
                f"the inventory knew {facts.gateway} as {vendor_text(facts, holder.mac)}, "
                f"last seen {_seconds(holder.last_seen)}",
                at=iso(holder.last_seen) if holder.last_seen else None,
                source="inventory",
            )
        )
    saved = inv.router.get("driver")
    if saved:
        model = inv.router.get("model") or "?"
        lines.append(
            Evidence(
                f"the last router poll used driver {saved} ({model}), chosen for the old gateway",
                source="inventory",
            )
        )
    return lines


def _swap_finding(facts: Facts, inv: InventoryFacts, current: str) -> Finding:
    assert facts.gateway is not None
    previous = inv.holders[facts.gateway][-1]
    old_vendor = previous.vendor or facts.vendor_of(previous.mac)
    new_vendor = facts.vendor_of(current)
    changed = old_vendor and new_vendor and old_vendor != new_vendor
    brand = f" from {old_vendor} to {new_vendor}" if changed else ""
    return Finding(
        id="gateway.swapped",
        severity="warning",
        title=(
            f"The gateway {facts.gateway} is a different device now{brand}: the box was replaced"
        ),
        evidence=tuple(_swap_evidence(facts, inv, current)),
        confidence="CONFIRMED",
        next_check=f"`router detect --host {facts.gateway}` identifies it (no login); "
        "`router doctor` shows which driver is configured; `router discover` refreshes the "
        "inventory",
        source=SOURCE,
    )


# ── the mesh ─────────────────────────────────────────────────────────────────
def _ping_lines(facts: Facts, node: MeshNodeFact) -> tuple[list[Evidence], PingStats | None]:
    ping = facts.pings.get(node.ip) if node.ip else None
    if ping is None:
        return [], None
    return [Evidence(ping_text(ping), at=iso(facts.now), source="icmp")], ping


def _unresolved_line(facts: Facts, ip: str, entry: Neighbour) -> Evidence:
    seen = entry.confirmed_s
    when = iso(facts.now - timedelta(seconds=seen)) if seen is not None else iso(facts.now)
    ago = f"; last confirmed reachable {human_duration(seen)} ago" if seen is not None else ""
    probes = entry.probes or "?"
    text = f"ip neigh: {ip} {entry.state} after {probes} ARP probe(s){ago}"
    return Evidence(text, at=when, source="ip neigh")


def _resolved_line(facts: Facts, node: MeshNodeFact, entry: Neighbour) -> tuple[Evidence, bool]:
    """The evidence of a live neighbour entry, and whether it is some other device's."""
    other = bool(entry.mac) and entry.mac != node.mac
    note = f": not the node's {node.mac} — another device holds the address now" if other else ""
    text = f"ip neigh: {node.ip} {entry.state} at {entry.mac}{note}"
    return Evidence(text, at=iso(facts.now), source="ip neigh"), other


def _node_state(
    facts: Facts, inv: InventoryFacts | None, node: MeshNodeFact
) -> tuple[bool | None, bool, list[Evidence]]:
    """(alive?, sure, evidence): True/False once something observed it, None when unknown."""
    if node.ip is None:
        return None, False, []
    lines, ping = _ping_lines(facts, node)
    entry = facts.neighbour(node.ip)
    if entry is not None and entry.state in UNRESOLVED:
        lines.append(_unresolved_line(facts, node.ip, entry))
    elif entry is not None and entry.resolved:
        line, other = _resolved_line(facts, node, entry)
        lines.append(line)
        if other:
            return False, False, lines
    if ping is not None:
        return ping.alive, True, lines
    if entry is not None:
        return entry.resolved, True, lines
    if inventory_is_fresh(facts, inv):
        return node.online, False, lines
    return None, False, lines


def _mesh(
    facts: Facts, inv: InventoryFacts | None, contributed: Contributed
) -> tuple[list[CheckStatus], list[Finding]]:
    if contributed.mesh is not None:
        return [CheckStatus("mesh", "ran", "from the mesh health report")], contributed.mesh
    if inv is None or not inv.mesh_nodes:
        return [CheckStatus("mesh", "ran", "no Xiaomi mesh nodes in the inventory")], []
    findings = [f for node in inv.mesh_nodes for f in _node_findings(facts, inv, node)]
    age = human_duration((facts.now - inv.last_sweep).total_seconds()) if inv.last_sweep else "?"
    detail = f"{len(inv.mesh_nodes)} node(s) from the inventory (source: inventory, {age} old)"
    return [CheckStatus("mesh", "ran", detail)], findings


def _node_label(node: MeshNodeFact) -> str:
    label = f"{node.ip or node.mac} ('{node.name or node.location or node.mac}'"
    label += f", {node.model}" if node.model else ""
    label += ", the mesh root" if node.root else ""
    return label + ")"


def _node_findings(facts: Facts, inv: InventoryFacts, node: MeshNodeFact) -> list[Finding]:
    alive, sure, lines = _node_state(facts, inv, node)
    label = _node_label(node)
    findings: list[Finding] = []
    if alive is False:
        findings.append(
            _unreachable(node, label, sure, [*lines, _inventory_line(facts, inv, node)])
        )
    if node.ap_mode is False:
        findings.append(_router_mode(facts, inv, label))
    return findings


def _unreachable(node: MeshNodeFact, label: str, sure: bool, lines: list[Evidence]) -> Finding:
    return Finding(
        id="mesh.node_unreachable",
        severity="critical",
        title=f"Mesh node {label} does not answer",
        evidence=capped(lines, "lines"),
        confidence="CONFIRMED" if sure else "INFERRED",
        next_check=(
            "check that the node has power and its cable (or a clear radio path to its parent); "
            f"`ping -c3 {node.ip}`; if it was replaced, `router discover` learns the new MAC"
        ),
        owner_must_act=True,
        source=SOURCE,
    )


def _node_details(node: MeshNodeFact) -> str:
    mode = {True: "access-point mode", False: "router mode", None: ""}[node.ap_mode]
    role = {True: "root", False: "satellite", None: ""}[node.root]
    parts = [f"ROM {node.rom}" if node.rom else "", mode, role]
    return ", ".join(p for p in parts if p)


def _inventory_line(facts: Facts, inv: InventoryFacts, node: MeshNodeFact) -> Evidence:
    seen = f"last seen online {_seconds(node.last_seen)}" if node.last_seen else "never seen online"
    details = _node_details(node)
    text = f"inventory: {node.mac} {seen}" + (f" ({details})" if details else "")
    if inv.last_sweep:
        age = human_duration((facts.now - inv.last_sweep).total_seconds())
        text += f"; the inventory snapshot is {age} old"
    return Evidence(text, at=iso(node.last_seen) if node.last_seen else None, source="inventory")


def _router_mode(facts: Facts, inv: InventoryFacts, label: str) -> Finding:
    stale = not inventory_is_fresh(facts, inv)
    return Finding(
        id="mesh.node_router_mode",
        severity="warning",
        title=f"Mesh node {label} runs in router mode, not access-point (bridge) mode",
        evidence=(
            Evidence(
                "the node reported wifi_ap=0 (router mode) to a discovery sweep at "
                f"{_seconds(inv.last_sweep)}",
                at=iso(inv.last_sweep) if inv.last_sweep else None,
                source="inventory",
            ),
            Evidence(
                "a router-mode node runs its own DHCP server and NAT on its factory subnet "
                "(Xiaomi: 192.168.31.0/24): clients that join it get an address with no way out",
                source="miwifi",
            ),
        ),
        confidence="INFERRED" if stale else "CONFIRMED",
        next_check="Mi Home app: the node -> Settings -> working mode -> wireless / access-point "
        "(bridge) mode; `router mesh` shows the mode of every node",
        owner_must_act=True,
        source=SOURCE,
    )


# ── devices and services ─────────────────────────────────────────────────────
def _expected_offline(facts: Facts, inv: InventoryFacts) -> list[Finding]:
    if not inventory_is_fresh(facts, inv):
        return []
    skip = {n.mac for n in inv.mesh_nodes} | ({inv.gateway.mac} if inv.gateway else set())
    missing = [d for d in inv.always_on if not d.online and d.mac not in skip]
    if not missing:
        return []
    lines = [
        evidence_at(
            d.last_seen or facts.now,
            f"{d.name or d.ip or d.mac} ({d.ip or '?'}, {vendor_text(facts, d.mac)}): last seen "
            f"{_seconds(d.last_seen)}, present in {(d.presence or 0) * 100:.0f} % of the "
            "week's sweeps",
            "inventory",
        )
        for d in missing[:MAX_LISTED]
    ]
    if len(missing) > MAX_LISTED:
        lines.append(Evidence(f"... {len(missing) - MAX_LISTED} more", source="summary"))
    return [
        Finding(
            id="device.expected-offline",
            severity="warning" if len(missing) >= 3 else "info",
            title=f"{len(missing)} device(s) that are normally always on are offline now",
            evidence=tuple(lines),
            confidence="CONFIRMED",
            next_check="several at once usually means one switch, access point or power strip: "
            "find what they share",
            owner_must_act=True,
            source=SOURCE,
        )
    ]


def _services(facts: Facts, inv: InventoryFacts) -> list[Finding]:
    if not inv.down_services:
        return []
    recent = [
        s
        for s in inv.down_services
        if s.checked_at is not None and facts.now - s.checked_at <= STALE_INFO
    ]
    lines = []
    for s in inv.down_services[:MAX_LISTED]:
        reason = s.error or (f"HTTP {s.http_status}" if s.http_status else "no answer")
        ago = ""
        if s.checked_at:
            ago = f", checked {human_duration((facts.now - s.checked_at).total_seconds())} ago"
        where = f"{s.scheme or 'http'}://{s.ip}:{s.port}/"
        text = f"{where} ({s.title or s.name or s.mac}): {reason}{ago}"
        lines.append(evidence_at(s.checked_at or facts.now, text, "inventory"))
    return [
        Finding(
            id="service.down",
            severity="warning",
            title=(
                f"{len(inv.down_services)} web service(s) of online devices fail their health check"
            ),
            evidence=tuple(lines),
            confidence="CONFIRMED" if recent else "INFERRED",
            next_check="the device is up but the service is not: restart that service; "
            "`router scan --ip <device>` re-checks it",
            owner_must_act=True,
            source=SOURCE,
        )
    ]
