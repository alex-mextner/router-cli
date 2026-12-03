"""Supplemental dnsmasq sources: local configuration/cache writes, remote reads only."""

from __future__ import annotations

import argparse
import sys
import uuid
from dataclasses import asdict, replace
from typing import Any

from .. import dhcp_source as D
from .._errors import RouterCliError, UsageError, unknown_item
from ..dhcp_cache import DhcpCache
from ..inventory import Inventory, now_iso
from . import _common as C

NAME = "dhcp-source"
SUMMARY = "read external dnsmasq leases/reservations over trusted SSH or local files"


def _parser() -> argparse.ArgumentParser:
    parser = C.parser(NAME, SUMMARY)
    sub = parser.add_subparsers(dest="verb", required=True)
    add = sub.add_parser("add", help="save a private source definition (no remote changes)")
    add.add_argument("name")
    add.add_argument("--lease-file", required=True, help="literal absolute dnsmasq lease path")
    add.add_argument("--config-file", help="literal absolute dnsmasq config path for reservations")
    add.add_argument("--ssh", help="existing OpenSSH host alias or user@host; omit for local files")
    add.add_argument("--json", action="store_true")
    listing = sub.add_parser("list", help="source definitions and last successful refresh/error")
    listing.add_argument("--json", action="store_true")
    remove = sub.add_parser("remove", help="forget only this local source and its cached metadata")
    remove.add_argument("name")
    remove.add_argument("--json", action="store_true")
    refresh = sub.add_parser("refresh", help="refresh one or all sources into local inventory")
    refresh.add_argument("name", nargs="?")
    refresh.add_argument("--json", action="store_true")
    leases = sub.add_parser("leases", help="read leases/reservations; use --cached for no network")
    leases.add_argument("name")
    leases.add_argument("--cached", action="store_true")
    leases.add_argument("--reserved", action="store_true")
    leases.add_argument("--match", help="case-insensitive substring of DHCP hostname, MAC or IP")
    leases.add_argument("--json", action="store_true")
    return parser


def _source(sources: dict[str, D.Source], name: str) -> D.Source:
    if name not in sources:
        raise unknown_item("DHCP source", name, sorted(sources))
    return sources[name]


def _definition(source: D.Source) -> dict[str, Any]:
    return {key: value for key, value in asdict(source).items() if key != "generation"}


def _warnings(snapshot: D.Snapshot) -> None:
    for warning in snapshot.warnings:
        print(f"router: {warning}", file=sys.stderr)


def _mutate(args: argparse.Namespace) -> int:
    with D.config_lock(), Inventory() as inv:
        sources = D.load_sources()
        cache = DhcpCache(inv.db)
        cache.reconcile(set(sources))
        if args.verb == "add":
            source = D.Source(args.name, args.lease_file, args.config_file, args.ssh)
            source.validate()
            previous = sources.get(source.name)
            if previous is not None and replace(previous, generation="") != source:
                raise UsageError(
                    "DHCP source already exists with different settings",
                    "replacement must withdraw the previous source's cached metadata",
                    f"run router dhcp-source remove {source.name}, then add it again",
                )
            if previous is None:
                source = replace(source, generation=uuid.uuid4().hex)
                cache.remove(source.name)
            else:
                source = previous
            sources[source.name] = source
            D.save_sources(sources)
            C.emit_json(_definition(source)) if args.json else print(
                f"Saved DHCP source {source.name}"
            )
            return 0
        _source(sources, args.name)
        del sources[args.name]
        D.save_sources(sources)
        cache.remove(args.name)
        if args.json:
            C.emit_json({"removed": args.name})
        else:
            print(f"Removed local DHCP source {args.name} and its cached metadata")
        return 0


def _changed_source(source: D.Source) -> tuple[dict[str, Any], RouterCliError]:
    error = UsageError(
        f"DHCP source {source.name!r} changed while refreshing",
        "the pending result was discarded without replacing cached metadata",
        "refresh the current source definition",
    )
    return {
        "source": source.name,
        "refreshed_at": None,
        "attempted_at": now_iso(),
        "stale": True,
        "error": error.what,
        "warnings": [],
    }, error


def _refresh_one(
    source: D.Source, cache: DhcpCache, *, json_output: bool
) -> tuple[dict[str, Any], RouterCliError | None]:
    if D.load_sources().get(source.name) != source:
        return _changed_source(source)
    snapshot: D.Snapshot | None = None
    error: RouterCliError | None = None
    try:
        snapshot = D.read_source(source)
    except RouterCliError as exc:
        error = exc
    # Slow reads never hold the configuration lock. The persisted per-definition
    # generation also detects remove/re-add with identical paths (the ABA case).
    with D.config_lock():
        sources = D.load_sources()
        if sources.get(source.name) != source:
            return _changed_source(source)
        cache.reconcile(set(sources))
        if error is not None:
            cache.failed(source.name, error.what, now_iso())
        else:
            assert snapshot is not None
            cache.replace(source.name, snapshot, now_iso())
            if not json_output:
                _warnings(snapshot)
        return {"source": source.name, **cache.status(source.name)}, error


def run(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.verb in {"add", "remove"}:
        return _mutate(args)
    sources = D.load_sources()
    # Definitions are replaced atomically. Read-only commands do not acquire a
    # writer lock or reconcile/delete any source-owned cached records.
    with Inventory() as inv:
        cache = DhcpCache(inv.db)
        if args.verb == "list":
            rows = [{**_definition(s), **cache.status(s.name)} for s in sources.values()]
            if args.json:
                C.emit_json({"sources": rows, "address_conflicts": cache.conflicts()})
            else:
                print(
                    C.table(
                        ["SOURCE", "SSH", "REFRESHED", "STALE", "ERROR"],
                        [
                            [
                                r["name"],
                                r["ssh"] or "local",
                                r["refreshed_at"],
                                r["stale"],
                                r["error"],
                            ]
                            for r in rows
                        ],
                    )
                )
                for conflict in cache.conflicts():
                    if "mac" in conflict:
                        detail = f"{conflict['mac']}: {', '.join(conflict['ips'])}"
                    else:
                        detail = f"{conflict['ip']}: {', '.join(conflict['macs'])}"
                    print(f"router: conflicting DHCP records for {detail}", file=sys.stderr)
            return 0
        if args.verb == "leases":
            source = _source(sources, args.name)
            if args.cached:
                status = cache.status(source.name)
                if status["refreshed_at"] is None:
                    raise UsageError(
                        "no successful cached DHCP snapshot",
                        "",
                        f"run router dhcp-source refresh {source.name}",
                    )
                snapshot = cache.snapshot(source.name)
            else:
                snapshot = D.read_source(source)
                status = {"refreshed_at": now_iso(), "stale": False, "error": None}
            leases = snapshot.leases()
            if args.reserved:
                leases = [row for row in leases if row.kind == "reservation"]
            if args.match:
                query = args.match.casefold()
                leases = [
                    row
                    for row in leases
                    if any(
                        query in value.casefold() for value in (row.mac, row.ip, row.hostname or "")
                    )
                ]
            if args.json:
                C.emit_json(
                    {
                        "source": source.name,
                        **status,
                        "warnings": snapshot.warnings,
                        "leases": leases,
                    }
                )
            else:
                _warnings(snapshot)
                if status["stale"]:
                    print(
                        f"router: cached snapshot is stale; last success {status['refreshed_at']}",
                        file=sys.stderr,
                    )
                print(
                    C.table(
                        ["MAC", "IP", "KIND", "ACTIVE LEASE", "EXPIRES", "HOSTNAME"],
                        [[r.mac, r.ip, r.kind, r.active, r.expires, r.hostname] for r in leases],
                    )
                )
            return 0

        selected = [_source(sources, args.name)] if args.name else list(sources.values())
        if not selected:
            raise UsageError("no DHCP sources configured", "", "run router dhcp-source add --help")
        failures: list[RouterCliError] = []
        result = []
        for source in selected:
            status, error = _refresh_one(source, cache, json_output=args.json)
            result.append(status)
            if error is not None:
                failures.append(error)
        if args.json:
            C.emit_json({"sources": result, "address_conflicts": cache.conflicts()})
        else:
            print(
                C.table(
                    ["SOURCE", "REFRESHED", "STALE", "ERROR"],
                    [[r["source"], r["refreshed_at"], r["stale"], r["error"]] for r in result],
                )
            )
        for error in failures:
            print(error.render(), file=sys.stderr)
        return failures[0].exit_code if failures else 0
