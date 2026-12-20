"""mesh — is every Xiaomi mesh node there, and is each doing a mesh node's job?

    router mesh [--node HOST ...] [--timeout S] [--no-login] [--json]

One row per Xiaomi node: model, ROM, region, name, mode (router or access point), root or
satellite, whether it answers, when it was last seen, and, with an admin password stored for
the node (`router login`), its uptime, DHCP-server state and router / access-point setting.
Under the table, ranked findings, each with its evidence, CONFIRMED / INFERRED and the
cheapest next check: a node that does not answer, a node in router mode that hands out its
own leases, two roots, a satellite whose root is gone, a node renamed or reset since the
inventory last saw it.

The work is :func:`router_cli.drivers.miwifi.mesh_health`, which ``router diagnose`` calls
too. Read-only: the public ``init_info`` and ``topo_graph`` of each node (two GETs, one for a
node that does not answer), the kernel's ARP table and the local inventory. The nodes are the
Xiaomi devices the inventory knows (``router discover``), the Xiaomi logins stored by
``router login``, every ``--node`` and every satellite a reachable root lists. A node whose
admin password is stored is also asked, in one admin session that is closed again, for its
uptime, network mode, own LAN address and DHCP server, and for its node list where that is not
public; the public answers stay the fallback. Exit codes:
0 every known node answered, 7 a known node did not, 5 no Xiaomi node is known.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .._errors import EXIT_NETWORK, EXIT_OK, MissingTargetError, UsageError
from ..drivers.miwifi import mesh_health
from ..durations import human_duration
from ..mesh.model import INFERRED, MeshNode, MeshReport
from . import _common as C

NAME = "mesh"
SUMMARY = "Xiaomi mesh health: each node's model, ROM, mode, root/satellite, reachability"

EPILOG = """\
Read-only. Asks each node for its two public answers (init_info, topo_graph; no login),
reads this machine's ARP table and the local inventory. A node that does not answer is a row
with its evidence, not an error.

The nodes: the Xiaomi devices in the inventory (`router discover` fills it), the Xiaomi
logins stored by `router login`, every --node, and every satellite a reachable root lists.

A node with an admin password stored for exactly that node (never another node's) is also
asked, in ONE admin session that is closed again, for its uptime, its router / access-point
setting, its own LAN address and its DHCP server, and for its node list where that is not
public. Store the password with `router login --driver miwifi --host <node> --no-default`;
without one the node keeps its public facts and a note names that command. --no-login never
opens a session.

In the table `?` marks a conclusion drawn from a heuristic, `*` a value last known from the
inventory (the node did not answer now). Findings carry CONFIRMED (read from an answer) or
INFERRED (concluded from what was read).

exit codes: 0 every known node answered; 7 a known node did not answer; 5 no Xiaomi node is
known (name one with --node, or run `router discover`)."""

_STATES = {"online": "online", "unreachable": "UNREACHABLE", "not-xiaomi": "NOT-XIAOMI"}


def _verdict(value: str, confidence: str) -> str:
    if value == "unknown":
        return "?"
    return value + ("?" if confidence == INFERRED else "")


def _stored(value: str | None, node: MeshNode) -> str:
    """A value, starred when it is only what the inventory last knew."""
    if not value:
        return ""
    return value + ("*" if node.identity_from == "inventory" else "")


def _seen(node: MeshNode) -> str:
    if node.last_seen_source == "probe":
        return "now"
    if node.last_seen is None:
        return "never"
    seconds = node.last_seen_age_s
    age = f", {human_duration(seconds, units=1)} ago" if seconds is not None else ""
    return f"{node.last_seen} (inventory{age})"


def _head(data: dict[str, Any]) -> str:
    summary, inventory = data["summary"], data["inventory"]
    head = (
        f"Xiaomi mesh: {summary['nodes']} node(s), {summary['reachable']} reachable, "
        f"{summary['unreachable']} unreachable"
    )
    if not inventory["last_discover"]:
        return head
    head += f"; inventory last refreshed {inventory['last_discover']}"
    if inventory["age_s"] is not None:
        head += f" ({human_duration(inventory['age_s'], units=1)} ago)"
    return head


def _uptime(n: MeshNode) -> str:
    return human_duration(n.uptime_s, units=1) if n.uptime_s is not None else ""


def _dhcp(n: MeshNode) -> str:
    return "" if n.dhcp_server is None else ("on" if n.dhcp_server else "off")


def _extras(nodes: list[MeshNode]) -> list[tuple[str, Callable[[MeshNode], str]]]:
    """The columns only an admin session can fill: shown when some node has a value."""
    extras: list[tuple[str, Callable[[MeshNode], str]]] = []
    if any(n.uptime_s is not None for n in nodes):
        extras.append(("uptime", _uptime))
    if any(n.dhcp_server is not None for n in nodes):
        extras.append(("dhcp", _dhcp))
    return extras


def _row(n: MeshNode, extras: list[tuple[str, Callable[[MeshNode], str]]]) -> list[str]:
    return [
        n.ip or n.mac or "?",
        _stored(n.name, n),
        _stored(n.hardware or n.model, n),
        _stored(n.rom, n),
        _verdict(n.mode, n.mode_confidence),
        _verdict(n.role, n.role_confidence),
        _STATES.get(n.state, n.state),
        *(cell(n) for _, cell in extras),
        _seen(n),
    ]


def _findings(report: MeshReport) -> list[str]:
    if not report.findings:
        return ["no findings: every known node answers and none looks misconfigured"]
    lines = [f"findings ({len(report.findings)}):"]
    for f in report.findings:
        lines.append(f"[{f.severity}] {f.title}  ({f.confidence})")
        lines += [f"  - {line}" for line in f.evidence]
        lines += [f"  next: {f.next_check}", ""]
    return lines


def render(report: MeshReport) -> str:
    """The text report: a table of nodes, then the findings."""
    extras = _extras(report.nodes)
    headers = ["address", "name", "model", "rom", "mode", "role", "state"]
    headers += [name for name, _ in extras] + ["last seen"]
    table = C.table(headers, [_row(n, extras) for n in report.nodes])
    lines = [_head(report.to_dict()), "", table, "", *_findings(report)]
    lines += [f"note: {note}" for note in report.notes]
    return "\n".join(lines).rstrip()


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, EPILOG)
    p.add_argument(
        "--node",
        action="append",
        default=[],
        metavar="HOST",
        help="also check this node (repeatable); the inventory and stored logins are always used",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=4.0,
        metavar="SECONDS",
        help="seconds for one request (default 4); the whole check takes at most 6x this + 1 "
        "(3x with --no-login)",
    )
    p.add_argument(
        "--no-login",
        action="store_true",
        help="stay anonymous: ask only the public answers, never open an admin session",
    )
    p.add_argument(
        "--all",
        action="store_true",
        help="every node: this is what it does without it (the inventory's Xiaomi nodes, every "
        "stored Xiaomi login and each --node), accepted like --all on the other commands",
    )
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = p.parse_args(argv)
    if args.timeout <= 0:
        raise UsageError(
            what=f"--timeout {args.timeout:g}",
            why="it must be a positive number of seconds",
            how="",
        )
    report = mesh_health(hosts=args.node, timeout=args.timeout, login=not args.no_login)
    if args.json:
        C.emit_json(report.to_dict())
    elif report.nodes:
        print(render(report))
    if not report.nodes:
        raise MissingTargetError(
            what="no Xiaomi mesh node is known",
            why="the inventory has none, no Xiaomi login is stored and no --node was given",
            how="run `router discover` (it learns Xiaomi nodes), or name one: "
            "`router mesh --node 192.168.0.20`",
        )
    # a node asked about that stays silent; a guessed candidate's "does not answer" is info only
    silent = any(
        f.code in ("node_unreachable", "address_not_xiaomi") and f.severity != "info"
        for f in report.findings
    )
    return EXIT_NETWORK if silent else EXIT_OK
