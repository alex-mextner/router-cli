"""model — what Xiaomi mesh health reads, decides and reports.

A node's own public answers reduced to what matters (``InitInfo``, ``Topology``), the two
decisions made from them (``derive_mode``, ``derive_role``: a value, a CONFIRMED / INFERRED
confidence and the evidence), what the inventory knew beforehand (``KnownNode``), and the
report (``MeshNode``, ``MeshFinding``, ``MeshReport``) whose ``to_dict`` is the JSON of
``router mesh --json``. Pure: no I/O, so every decision is testable without a router.

Vocabulary, used by every module of the package:
    confidence  ``CONFIRMED`` (read from an answer or a table; nothing else assumed) or
                ``INFERRED`` (a heuristic, a stored value, or signals that disagree)
    severity    ``critical`` | ``warning`` | ``info`` (``SEVERITIES``, most urgent first)
    state       ``online`` | ``unreachable`` | ``not-xiaomi`` (a node row's state)
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..durations import human_duration

CONFIRMED = "CONFIRMED"
INFERRED = "INFERRED"
SEVERITIES = ("critical", "warning", "info")
FACTORY_SUBNET = ipaddress.IPv4Network("192.168.31.0/24")
FACTORY_GATEWAY = "192.168.31.1"
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")  # IPv4 or a host name


# ── small readers ────────────────────────────────────────────────────────────
def flag(value: Any) -> bool | None:
    """The firmware's 0/1 flags arrive as ints, strings or booleans."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int | str) and str(value).strip() in ("0", "1"):
        return str(value).strip() == "1"
    return None


def text(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    return str(value).strip() or None


def whole(value: Any) -> int | None:
    """A whole number from a number or a numeric string, else None.
    SYNC: drivers/miwifi.py ``_int`` (the driver cannot be imported from here)."""
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def addr(value: Any) -> str | None:
    """An IPv4 address as text, or None. Addresses come out of a database and out of other
    devices' answers, and end up in a URL."""
    found = text(value)
    try:
        return str(ipaddress.IPv4Address(found)) if found else None
    except ValueError:
        return None


def in_factory_subnet(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip or "") in FACTORY_SUBNET
    except ValueError:
        return False


def when(condition: bool, line: str) -> list[str]:
    """``[line]`` if ``condition``, else nothing: keeps evidence lists branch-free. ``line`` is
    built either way, so it must not fail when ``condition`` is false."""
    return [line] if condition else []


def present(line: str | None) -> list[str]:
    """``[line]`` if there is one, else nothing."""
    return [line] if line else []


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).replace(microsecond=0).isoformat()


def age_s(now: float, when_iso: str | None) -> int | None:
    """Seconds from the ISO time ``when_iso`` to ``now``; None when absent or malformed."""
    if not when_iso:
        return None
    try:
        return max(0, int(now - datetime.fromisoformat(when_iso).timestamp()))
    except ValueError:
        return None


def age(now: float, when_iso: str | None) -> str | None:
    seconds = age_s(now, when_iso)
    return None if seconds is None else human_duration(seconds, units=1)


def near_mac(a: str, b: str, span: int = 16) -> bool:
    """Same first five octets, last octets within ``span``: one box's LAN MAC and radios.
    SYNC: commands/discover.py ``_near`` (that module cannot be imported from here)."""
    if not a or not b or a[:14] != b[:14]:
        return False
    try:
        return abs(int(a[15:], 16) - int(b[15:], 16)) <= span
    except ValueError:
        return False


# ── what a node says about itself ────────────────────────────────────────────
@dataclass(frozen=True)
class InitInfo:
    """A node's public ``init_info``, reduced to what mesh health reads. The device
    identifiers the answer carries (``routerId``, ``id``, ``imei``, ``miioDid``) are dropped."""

    model: str
    hardware: str | None = None
    display_name: str | None = None
    rom: str | None = None
    name: str | None = None
    region: str | None = None
    country: str | None = None
    initialized: bool | None = None  # ``inited``: False = the setup wizard never finished
    ap_mode: bool | None = None  # ``wifi_ap``: True = access-point / bridge mode
    child_router: bool | None = None
    mesh_key: bool = False  # a ``mesh_nodes`` key, which only a mesh root carries
    mesh_nodes: int | None = None
    internet: bool | None = None  # ``connect``: the node's own internet check


def parse_init_info(data: Any) -> InitInfo | None:
    """None unless ``data`` is a Xiaomi router's answer (``model`` ``xiaomi.router.*``).
    Missing, extra and oddly typed fields are tolerated: firmware versions differ."""
    if not isinstance(data, dict):
        return None
    model = text(data.get("model"))
    if not model or not model.startswith("xiaomi.router"):
        return None
    mesh = data.get("mesh_nodes")
    return InitInfo(
        model=model,
        hardware=text(data.get("hardware")),
        display_name=text(data.get("displayName")),
        rom=text(data.get("romversion")),
        name=text(data.get("routername")),
        region=text(data.get("bdregion")) or text(data.get("server")),
        country=text(data.get("countrycode")),
        initialized=flag(data.get("inited")),
        ap_mode=flag(data.get("wifi_ap")),
        child_router=flag(data.get("child_router")),
        mesh_key="mesh_nodes" in data,
        mesh_nodes=len(mesh) if isinstance(mesh, list | dict) else None,
        internet=flag(data.get("connect")),
    )


@dataclass(frozen=True)
class Topology:
    """A node's own ``topo_graph`` view. ``leafs`` (a root only) are ``parse_mesh_nodes``
    summaries of every satellite it lists."""

    ip: str | None
    name: str | None
    placement: str | None
    ssid: str | None
    mode: int | None
    clients: int | None
    leafs: list[dict[str, Any]]


@dataclass(frozen=True)
class AdminFacts:
    """What an admin session reads besides the uptime and the LAN MAC (``misystem/status``):
    the firmware's network-mode word (``netmode``: ``wifiapmode``, ``lanapmode``, ``whc_re``,
    ``whc_cap``, ``recovery`` or raw text), the node's own LAN address and whether its DHCP
    server is on, each with the raw ``endpoint: key=value`` it was read from. Parsed by
    ``mesh.admin``; shapes documented, not captured."""

    netmode: str | None = None
    lan_ip: str | None = None
    lan_ip_from: str | None = None
    dhcp_server: bool | None = None
    dhcp_from: str | None = None


# ── decisions ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Verdict:
    """A decision and what it rests on. ``confidence`` is CONFIRMED when the field the
    firmware sets for exactly this says so and nothing contradicts it, else INFERRED;
    ``evidence`` holds the signals, each a line a person can check."""

    value: str
    confidence: str
    evidence: list[str]


def _public_mode(info: InitInfo | None, topo: Topology | None) -> Verdict:
    """What the public answers say: ``ap`` (access point / bridge), ``router`` or ``unknown``."""
    ap = info.ap_mode if info is not None else None
    address = topo.ip if topo is not None else None
    factory = in_factory_subnet(address)
    on_factory = (
        f"topo_graph puts the node at {address}, inside the factory subnet {FACTORY_SUBNET}"
    )
    if ap is True:
        evidence = ["init_info wifi_ap=1 (access-point / bridge mode)"]
        if factory:
            return Verdict("unknown", INFERRED, [*evidence, f"but {on_factory}: they disagree"])
        return Verdict("ap", CONFIRMED, evidence)
    if ap is False:
        evidence = ["init_info wifi_ap=0 (not in access-point / bridge mode)"]
        if factory:
            return Verdict("router", CONFIRMED, [*evidence, on_factory])
        return Verdict("router", INFERRED, evidence)
    if factory:
        return Verdict("router", INFERRED, [f"init_info has no wifi_ap flag, but {on_factory}"])
    return Verdict("unknown", INFERRED, ["init_info has no wifi_ap flag and topo_graph no address"])


_ADMIN_MODES = {"wifiapmode": "ap", "lanapmode": "ap"}  # the netmode words that name a mode


def derive_mode(
    info: InitInfo | None, topo: Topology | None, admin: AdminFacts | None = None
) -> Verdict:
    """``ap`` (access point / bridge), ``router`` or ``unknown``. The public answers decide;
    an admin session's ``netmode`` corroborates them (two signals that agree: CONFIRMED),
    fills a gap (INFERRED), or contradicts them (``unknown``, both signals as evidence)."""
    public = _public_mode(info, topo)
    word = admin.netmode if admin is not None else None
    if word is None:
        return public
    named = _ADMIN_MODES.get(word)
    line = f"admin API xqnetwork/get_netmode netmode={word}"
    if named is None:
        note = f"{line} (names no router or access-point mode)"
        return Verdict(public.value, public.confidence, [*public.evidence, note])
    if public.value == named:
        return Verdict(named, CONFIRMED, [*public.evidence, line])
    if public.value == "unknown":
        return Verdict(named, INFERRED, [*public.evidence, line])
    return Verdict("unknown", INFERRED, [*public.evidence, line, "the signals disagree"])


def _topology_signals(topo: Topology | None) -> tuple[list[str], list[str], list[str]]:
    """(root signals, satellite signals, notes) from the node's own topology."""
    root: list[str] = []
    child: list[str] = []
    notes: list[str] = []
    if topo is None:
        return root, child, notes
    if topo.mode == 2:
        root.append("topo_graph mode=2 (mesh root)")
    elif topo.mode == 3:
        child.append("topo_graph mode=3 (satellite)")
    elif topo.mode is not None:
        notes.append(f"topo_graph mode={topo.mode} (neither 2, a root, nor 3, a satellite)")
    root += when(bool(topo.leafs), f"topo_graph lists {len(topo.leafs)} satellite(s)")
    return root, child, notes


def derive_role(info: InitInfo | None, topo: Topology | None) -> Verdict:
    """``root``, ``child`` (a satellite) or ``unknown``. ``topo_graph`` ``mode`` (2 / 3) is
    the firmware's own word for it; ``child_router`` and the ``mesh_nodes`` key corroborate or
    contradict it, and a lone corroborating signal is only INFERRED."""
    root, child, notes = _topology_signals(topo)
    not_child = info is not None and info.child_router is False
    if info is not None:
        root += when(info.mesh_key, "init_info carries mesh_nodes (a mesh root's key)")
        child += when(info.child_router is True, "init_info child_router=1")
    if root and child:
        zero = when(not_child, "init_info child_router=0")
        return Verdict("unknown", INFERRED, [*root, *child, *notes, *zero, "the signals disagree"])
    if root:
        zero = when(not_child, "init_info child_router=0 (not a satellite)")
        return Verdict(
            "root", CONFIRMED if topo and topo.mode == 2 else INFERRED, [*root, *notes, *zero]
        )
    if child:
        zero = when(not_child, "init_info child_router=0 disagrees with the topology")
        sure = topo is not None and topo.mode == 3 and not not_child
        return Verdict("child", CONFIRMED if sure else INFERRED, [*child, *notes, *zero])
    zero = when(not_child, "init_info child_router=0")
    return Verdict(
        "unknown", INFERRED, [*notes, *zero, "no role signal in init_info or topo_graph"]
    )


# ── the report ───────────────────────────────────────────────────────────────
@dataclass
class MeshNode:
    """One Xiaomi node. ``state``: ``online`` (answered as a Xiaomi router), ``unreachable``
    (no answer: a first-class state, with its evidence) or ``not-xiaomi`` (the address
    answers, but not as one). ``identity_from``: ``live`` (just answered), ``inventory``
    (stored from an earlier answer) or ``guess`` (only a Xiaomi OUI / a name / a DHCP
    reservation says it is a node). ``mode``: ``ap`` | ``router`` | ``unknown``; ``role``:
    ``root`` | ``child`` | ``unknown``; both with a CONFIRMED / INFERRED confidence. ``basis``:
    why the row exists (``inventory``, ``credentials``, ``argument``, ``topology`` or
    ``address``). ``admin`` says what became of the admin session (``off``: not asked;
    ``skipped``: no stored login for this node; ``failed``; ``read``); ``netmode``,
    ``lan_ip``, ``dhcp_server`` and ``uptime_s`` come from it only. ``placement`` is the room
    set in the Xiaomi app ("default" = never set or
    reset); ``topo_mode`` the raw ``topo_graph`` mode (2 root, 3 satellite)."""

    ip: str | None
    mac: str | None
    state: str
    reachable: bool
    basis: str
    identity_from: str
    in_inventory: bool = False
    model: str | None = None
    hardware: str | None = None
    display_name: str | None = None
    rom: str | None = None
    region: str | None = None
    country: str | None = None
    name: str | None = None
    placement: str | None = None
    mode: str = "unknown"
    mode_confidence: str = INFERRED
    role: str = "unknown"
    role_confidence: str = INFERRED
    topo_mode: int | None = None
    initialized: bool | None = None
    clients: int | None = None
    uptime_s: int | None = None  # only with an admin session: the public answers have none
    booted_at: str | None = None
    admin: str = "off"  # the admin session: off | skipped (no stored login) | failed | read
    netmode: str | None = None  # the firmware's network-mode word (admin session only)
    lan_ip: str | None = None  # the node's own LAN address as its admin API reports it
    dhcp_server: bool | None = None  # its DHCP server on / off (admin session only)
    last_seen: str | None = None
    last_seen_source: str | None = None  # ``probe`` (just now) or ``inventory``
    last_seen_age_s: int | None = None
    error: str | None = None
    evidence: list[str] = field(default_factory=list)


@dataclass
class MeshFinding:
    """Something worth a person's attention. ``severity``: ``critical`` | ``warning`` |
    ``info``. ``confidence``: CONFIRMED (observed) or INFERRED (a conclusion drawn from what
    was observed). ``evidence`` lines say what was seen; ``next_check`` is the cheapest thing
    to do to confirm or fix it. ``code`` is a stable id; ``nodes`` the addresses concerned."""

    code: str
    severity: str
    title: str
    evidence: list[str]
    confidence: str
    next_check: str
    nodes: list[str] = field(default_factory=list)


@dataclass
class MeshReport:
    """What ``mesh_health`` returns: ``nodes`` (roots first) and ``findings`` (most urgent
    first), plus how fresh the inventory behind them is."""

    generated_at: str
    nodes: list[MeshNode] = field(default_factory=list)
    findings: list[MeshFinding] = field(default_factory=list)
    inventory_last_discover: str | None = None
    inventory_last_poll: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """The JSON of ``router mesh --json`` (keys are only ever added)."""
        generated = datetime.fromisoformat(self.generated_at).timestamp()
        return {
            "generated_at": self.generated_at,
            "inventory": {
                "last_discover": self.inventory_last_discover,
                "last_poll": self.inventory_last_poll,
                "age_s": age_s(generated, self.inventory_last_discover),
            },
            "summary": self._summary(),
            "nodes": [asdict(n) for n in self.nodes],
            "findings": [asdict(f) for f in self.findings],
            "notes": list(self.notes),
        }

    def _summary(self) -> dict[str, Any]:
        roles = Counter(n.role for n in self.nodes)
        severities = Counter(f.severity for f in self.findings)
        return {
            "nodes": len(self.nodes),
            "reachable": sum(n.reachable for n in self.nodes),
            "unreachable": sum(not n.reachable for n in self.nodes),
            "roots": roles["root"],
            "children": roles["child"],
            "router_mode": sum(n.mode == "router" for n in self.nodes),
            "findings": {s: severities[s] for s in SEVERITIES},
        }


# ── what the inventory knows ─────────────────────────────────────────────────
@dataclass
class KnownNode:
    """One node known before anything is asked of it. ``strength``: ``facts`` (a stored
    init_info / topology, or the Xiaomi router lists it as a mesh node: it was one),
    ``configured`` (a stored login, or named by the caller), ``name`` (named like a Xiaomi
    router) or ``reservation`` (a Xiaomi OUI with a DHCP reservation: a guess, probed but
    only reported once it answers or as an informational "does not answer")."""

    ip: str | None = None
    mac: str | None = None
    basis: str = "inventory"
    strength: str = "facts"
    name: str | None = None
    placement: str | None = None
    model: str | None = None
    hardware: str | None = None
    display_name: str | None = None
    rom: str | None = None
    role: str | None = None  # "root" | "child" as of ``facts_at``
    topo_mode: int | None = None
    ap: bool | None = None
    clients: int | None = None
    reserved_ip: str | None = None
    last_seen: str | None = None
    last_seen_ip: str | None = None
    facts_at: str | None = None


@dataclass
class FactorySighting:
    """A device the inventory saw with an address of ``FACTORY_SUBNET``."""

    mac: str
    ip: str
    first_seen: str | None = None
    last_seen: str | None = None
    online: bool = False  # seen within the inventory's online grace period of ``now``
    vendor: str | None = None
    name: str | None = None


@dataclass
class KnownNodes:
    nodes: list[KnownNode] = field(default_factory=list)
    factory_sightings: list[FactorySighting] = field(default_factory=list)
    last_discover: str | None = None
    last_poll: str | None = None
    notes: list[str] = field(default_factory=list)
