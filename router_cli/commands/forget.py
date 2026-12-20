"""forget — remove a stored router login (and say nothing to the router).

It only removes what `router login` stored on this machine; it sends nothing to the router.
(Admin sessions need no separate logout: every command already closes a session it had to
open when it ends, unless it was run with ``--keep-session``.) The router is named like
anywhere else: IP, MAC, name, driver or model; a login the migration of an old IP-keyed file
kept as ``stale`` or ``pending`` is named by the address it was saved under.
"""

from __future__ import annotations

from .. import addresses, credentials, routers
from .._errors import MissingTargetError, UsageError
from ..models import is_ipv4
from . import _common as C

NAME = "forget"
SUMMARY = "forget a stored router login (nothing is sent to the router)"

EPILOG = f"""\
ROUTER is {routers.HELP}. A stale or pending entry kept by the migration of an old
IP-keyed credentials.json is named by its old address: `router forget 192.168.0.1`.
Ambiguous selectors list the candidates and change nothing."""


def _pool(entries: list[credentials.Entry]) -> list[routers.Router]:
    """A pool the shared selector can search: a usable login is its router (with the model and
    names the inventory knows it by); a stale or pending one is named by the address it was
    saved under. Local reads only."""
    known = {r.mac: r for r in routers.known_routers() if r.entry}
    return [
        known.get(e.mac) or routers.Router(e.mac, e.macs, e.name, e.driver, entry=e)
        if e.state == "ok"
        else routers.Router("", (), e.host, e.driver, entry=e)
        for e in entries
    ]


def _claims(host: str, entries: list[credentials.Entry]) -> list[credentials.Entry]:
    """Every entry that has to do with ``host``: saved under it, or last seen there."""
    out = [e for e in entries if e.host == host]
    for e in entries:
        seen = addresses.previous(list(e.macs)) if e.state == "ok" else None
        if seen and seen.ip == host:
            out.append(e)
    return out


def _at_address(host: str, entries: list[credentials.Entry]) -> credentials.Entry:
    """The entry saved under ``host`` (stale / pending) or last seen there (the address cache);
    nothing is sent: forgetting is local. Several matches are listed and refused: an address
    changes hands, and removing a login by it must not pick one silently."""
    parked = [e for e in entries if e.host == host]
    if len(parked) == 1:  # saved under exactly this address: that is what is meant
        return parked[0]
    hits = _claims(host, entries)
    if not hits:
        raise MissingTargetError(
            what=f"no stored login is saved under or last seen at {host}",
            why="forget looks at what is stored here only; it does not ask the LAN who answers",
            how="name it by MAC or name: `router forget <mac|name>` (`router login --list`)",
        )
    if len(hits) > 1:
        listed = "; ".join(
            f"{e.name or e.host or e.mac} ({e.mac or 'no MAC'}, {e.state})" for e in hits
        )
        raise UsageError(
            what=f"{host} matches {len(hits)} stored logins",
            why=f"candidates: {listed}",
            how="name one by MAC or name: `router forget <mac|name>`",
        )
    return hits[0]


def _chosen(selector: str, entries: list[credentials.Entry]) -> credentials.Entry:
    if is_ipv4(selector.strip()):
        return _at_address(selector.strip(), entries)
    return routers.select(selector, _pool(entries)).entry  # type: ignore[return-value]


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, EPILOG)
    p.add_argument("selector", nargs="?", metavar="ROUTER", help=routers.HELP)
    p.add_argument("--router", "-r", metavar="ROUTER", help="same as the positional ROUTER")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    with credentials.no_migration():  # nothing is probed to forget something
        selector = C.selector_of(args) or credentials.default_id()
        if not selector:
            raise MissingTargetError(
                what="no router to forget",
                why="no selector was given and there is no default router",
                how="name one: `router forget <ip|mac|name>`",
            )
        chosen = _chosen(selector, credentials.entries(("ok", "pending", "stale")))
        removed = credentials.remove(chosen.mac if chosen.state == "ok" else chosen.host)
    label = chosen.name or chosen.host or chosen.mac
    if args.json:
        C.emit_json(
            {
                "router": label,
                "mac": chosen.mac or None,
                "state": chosen.state,
                "removed_from": removed,
            }
        )
    else:
        print(
            f"forgot {label} ({chosen.state}; removed from: {', '.join(removed)})"
            if removed
            else f"nothing stored for {label}"
        )
    return 0
