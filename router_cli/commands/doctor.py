"""doctor — say what works, what does not, and exactly how to fix each gap.

Checks, in order: Python, the credentials file (and its permissions), the OS keyring, the
inventory database, the OUI table and icon rules, then the router itself — reachable,
recognised, whether the driver configured for the host is the one that recognises it,
credentials stored, admin session usable — and, when the host is the default gateway, whether
it is still the box the inventory knows (a swapped gateway). Every router check is a GET;
doctor never logs in unless credentials are stored for the driver that recognised the host
and the session is gone (then it logs in once, which is what every other command would do
too). A driver configured for another device than the one that answers (--driver,
ROUTER_CLI_DRIVER, or the login stored for the router with that MAC in credentials.json) is
reported with its fix, and is never run against the host.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import credentials, drivers, icons, oui, routers
from .._errors import (
    EXIT_NETWORK,
    EXIT_OK,
    EXIT_PERMISSION,
    EXIT_ROUTER,
    RouterCliError,
    UsageError,
)
from ..config import default_gateway
from ..inventory import GatewayChange, GatewaySighting, Inventory, to_epoch
from ..lan import sweep
from ..lan import world as _world
from . import _common as C

NAME = "doctor"
SUMMARY = "check credentials, database, router reachability, its driver, a swapped gateway"

# A gateway swap the inventory has already recorded stays a warning this long.
SWAP_NEWS_DAYS = 30


def _mark(ok: bool | None) -> str:
    return "✓" if ok else ("·" if ok is None else "✗")


EPILOG = """\
every router check is a GET; nothing is written, and a login happens only when credentials
are stored for the driver that recognised the host.

findings (a mark per check, `fix:` says what to run):
  ✓ fine   ✗ broken   · worth knowing (an unset thing, a swapped gateway)
  driver   the driver stored for the router (credentials.json), --driver or ROUTER_CLI_DRIVER
           against the one whose GET-only probe recognises it. When they differ it is the
           stale one that is wrong: it is not run against the host, and the fix names the
           `router login` to run.
  gateway  the default gateway's MAC (ARP table) against the inventory's history of
           gateways: a new MAC / vendor means the router was replaced (`router discover`
           records it, `router inventory update` polls the new box; the row stays a note
           until both have happened). Only for the host that is the default gateway.

which router: like every command, the positional ROUTER / --router (IP, MAC, name, driver,
model), --host (a raw address), else the stored default, else the gateway; --all runs the
whole report for every stored router.

exit codes: 0 all fine, 7 not reachable or no driver recognises the host, 8 no usable admin
session, 10 the configured driver is not the one that answers

--json prints {"ok": bool, "checks": [{"section", "check", "ok", "detail", "fix"}]}."""


Check = Callable[..., None]  # check(section, name, ok, detail, fix="")


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    C.add_router_args(p, positional=True, all_=True)
    p.add_argument("--no-router", action="store_true", help="only the local checks")
    args = p.parse_args(argv)
    if args.all and args.no_router:
        raise UsageError(
            what="--all with --no-router",
            why="--all runs the report once per stored router, and listing them may probe an "
            "old credentials file; --no-router promises to send nothing",
            how="drop one of them",
        )
    if args.all:
        return C.for_each_router(args, _run_one)
    return _run_one(args)


def _run_one(args: argparse.Namespace) -> int:
    if args.no_router:  # "only the local checks" sends nothing, not even to migrate a file
        with credentials.no_migration():
            return _checks(args)
    return _checks(args)


def _checks(args: argparse.Namespace) -> int:
    checks: list[dict[str, Any]] = []

    def check(section: str, name: str, ok: bool | None, detail: str, fix: str = "") -> None:
        checks.append({"section": section, "check": name, "ok": ok, "detail": detail, "fix": fix})

    _local_checks(check)
    code = EXIT_OK if args.no_router else _router_checks(args, check)
    _report(checks, code, as_json=args.json)
    return code


def _local_checks(check: Check) -> None:
    py_ok = sys.version_info >= (3, 11)
    check("local", "python", py_ok, sys.version.split()[0], "" if py_ok else "install Python 3.11+")
    try:
        data = credentials.load_file()
        stored = sorted(data["routers"])
        parked = [*data["pending"], *data["stale"]]
        check(
            "local",
            "credentials",
            bool(stored) or None,
            f"{credentials.path()}: {len(stored)} router(s), default {data.get('default') or '-'}"
            + (f"; {len(data['pending'])} pending, {len(data['stale'])} stale" if parked else ""),
            "" if stored else "run `router login` (needed when no admin session is open)",
        )
        for host in data["stale"]:
            check(
                "local",
                f"stale login {host}",
                None,
                str(data["stale"][host].get("reason") or "saved for another device"),
                f"`router forget {host}` removes it",
            )
    except RouterCliError as exc:
        check("local", "credentials", False, exc.what, exc.how)
    keyring = credentials.available_keyring()
    check("local", "os keyring", None, keyring.name if keyring else "none (the file store is used)")
    try:
        with Inventory() as inv:
            check("local", "inventory db", True, f"{inv.path} ({inv.poll_count()} poll(s))")
    except Exception as exc:  # sqlite3 / OS errors: report, don't crash the doctor
        check("local", "inventory db", False, str(exc), "set ROUTER_CLI_DB to a writable path")
    entries = len(oui.table())
    check(
        "local",
        "oui table",
        entries > 1000,
        f"{entries} prefixes ({oui.source()})",
        "" if entries > 1000 else "run `router oui update`",
    )
    try:
        rules, _default = icons.load_rules()
        check("local", "icon rules", True, f"{len(rules)} rule(s)")
    except RouterCliError as exc:
        check("local", "icon rules", False, exc.what, exc.how)


def _report(checks: list[dict[str, Any]], code: int, as_json: bool) -> None:
    if as_json:
        ok = code == EXIT_OK and all(c["ok"] is not False for c in checks)
        C.emit_json({"ok": ok, "checks": checks})
        return
    section = ""
    for c in checks:
        if c["section"] != section:
            section = c["section"]
            print(("\n" if checks.index(c) else "") + section)
        print(f"  {_mark(c['ok'])} {c['check']:<14} {c['detail']}")
        if c["fix"] and c["ok"] is not True:
            print(f"      fix: {c['fix']}")


_Row = tuple[bool | None, str, str]  # (ok, detail, fix) of one doctor row


@dataclass(frozen=True)
class GatewayState:
    """The default gateway as seen now (ARP) against what the inventory remembers."""

    ip: str
    mac: str | None  # None: the ARP table has no entry for it
    vendor: str | None
    history: list[GatewaySighting]
    change: GatewayChange | None
    polled_driver: str  # the driver of the last router poll of this address, "" if none
    polled: str  # "<driver> <model>" of that poll
    polled_at: str  # when


def _arp_mac(gateway: str) -> str | None:
    neighbour = sweep.neighbors().get(gateway)
    return neighbour.mac if neighbour and neighbour.mac else None


def gateway_state(host: str) -> GatewayState | None:
    """The state of ``host`` as the default gateway; None when there is nothing to judge:
    it is not the default gateway, or the inventory has neither a gateway history nor a
    router poll of this address to compare with. Read-only."""
    gateway = default_gateway()
    if not gateway or gateway != host:
        return None
    mac = _arp_mac(gateway)
    try:
        with Inventory() as inv:
            history = inv.gateway_history()
            change = inv.gateway_change(mac, routers.stored_macs(mac))
            router = inv.router()
            polled_at = inv.meta("last_poll") or ""
    except (sqlite3.Error, OSError):
        return None  # the "inventory db" row already reports a broken database
    polled_driver = (router["driver"] or "") if router["host"] == gateway else ""
    if not history and not polled_driver:
        return None
    polled = f"{polled_driver} {router['model'] or ''}".strip()
    vendor = change.vendor if change else next((g.vendor for g in history if g.mac == mac), None)
    return GatewayState(gateway, mac, vendor, history, change, polled_driver, polled, polled_at)


def _judge_mac_swap(
    state: GatewayState, change: GatewayChange, now: float, found: tuple[str, str] | None
) -> _Row:
    here = f"{state.mac} ({state.vendor or 'unknown vendor'})"
    before = f"{change.previous.mac} ({change.previous.vendor or 'unknown vendor'})"
    polled = f" (last router poll: {state.polled})" if state.polled else ""
    when = change.previous.last_seen[:10]
    if not change.recorded:
        detail = (
            f"the default gateway {state.ip} is now {here}; the inventory last saw {before} as "
            f"the gateway on {when}{polled}: the router was replaced"
        )
        return None, detail, "run `router discover` to record the new gateway"
    detail = (
        f"{state.ip} is {here}; the inventory already recorded the swap: the gateway "
        f"was {before} until {when}{polled}"
    )
    try:
        age_days = (now - to_epoch(change.previous.last_seen)) / 86400
    except ValueError:
        age_days = 0.0
    if age_days > SWAP_NEWS_DAYS or (found and state.polled_driver == found[0]):
        return True, detail, ""  # history, or the new router has been polled: nothing left to do
    return (
        None,
        detail,
        "run `router inventory update` so the inventory polls the new router (`router login` "
        "for it first, if the credentials row says so)",
    )


def _judge_poll(state: GatewayState, found: tuple[str, str]) -> _Row:
    """The driver that recognises the host is not the one of the inventory's last poll."""
    label = drivers.describe(*found)
    polled_on = f" ({state.polled_at[:10]})" if state.polled_at else ""
    detail = (
        f"{state.ip} answers as a {label} (driver {found[0]}), but the inventory's last "
        f"router poll{polled_on} of this address was {state.polled}: the router was replaced"
    )
    fix = (
        f"`router login --driver {found[0]} --host {state.ip}`, then `router inventory "
        "update` so the inventory describes the new device"
    )
    return None, detail, fix


def judge_gateway(
    state: GatewayState, found: tuple[str, str] | None, now: float
) -> tuple[bool | None, str, str] | None:
    """(ok, detail, fix) for the gateway row, None for no row. A swap is a warning (None), not
    a failure of the setup; one the inventory recorded more than SWAP_NEWS_DAYS ago is
    history (True). Two signals: the gateway's MAC against the history of gateway MACs, and
    the driver that recognises the host against the driver of the inventory's last poll."""
    if state.change is not None:
        return _judge_mac_swap(state, state.change, now, found)
    if found and state.polled_driver and state.polled_driver != found[0]:
        return _judge_poll(state, found)
    if state.mac and state.history:
        here = f"{state.mac} ({state.vendor or 'unknown vendor'})"
        return True, f"{state.ip} is {here}, the gateway the inventory knows", ""
    return None


def _probe_host(args: argparse.Namespace, check: Check) -> tuple[str, tuple[str, str] | None] | int:
    """(base URL, what the GET-only probes found) or the exit code of the step that failed."""
    try:
        base = C.resolve_host(args)
    except RouterCliError as exc:
        # a selector that is ambiguous is a usage error (exit 2) and its candidates are the point
        check(
            "router", "address", False, f"{exc.what}: {exc.why}" if exc.why else exc.what, exc.how
        )
        return exc.exit_code
    check("router", "address", True, base)
    try:
        found = drivers.detect(_world.WORLD.transport(base, args.timeout))
    except RouterCliError as exc:
        check("router", "reachable", False, exc.why or exc.what, exc.how)
        return EXIT_NETWORK
    check("router", "reachable", True, "answers HTTP")
    return base, found


def _driver_checks(
    args: argparse.Namespace, check: Check, base: str, found: tuple[str, str] | None
) -> str | int:
    """The driver and gateway rows. Returns the driver the rest of the checks run with, or
    the exit code when the configured one is not (or no driver) for this host."""
    host = credentials.host_key(base)  # what the checks name (scheme-less, port kept)
    typed = _typed_host(args, base)  # what the repair commands name: the scheme the user chose
    state = gateway_state(C.resolve_target(args).ip)  # the gateway is compared by its bare address
    gateway = judge_gateway(state, found, time.time()) if state else None
    try:
        configured = C.configured_driver(args, C.resolve_target(args).entry)
    except RouterCliError as exc:  # a driver name this version does not know
        check("router", "driver", False, exc.what, exc.how)
        return EXIT_NETWORK
    verdict = C.judge_driver(
        host,
        configured,
        found,
        swapped=bool(gateway and gateway[0] is None),
        repair_host=typed,
        repair_user=getattr(args, "user", None) or os.environ.get("ROUTER_CLI_USER"),
    )
    check("router", "driver", verdict.ok, verdict.detail, verdict.fix)
    if gateway:
        check("router", "gateway", *gateway)
    if verdict.name is None:
        return EXIT_ROUTER if found else EXIT_NETWORK
    return verdict.name


def _typed_host(args: argparse.Namespace, base: str) -> str:
    """How a repair command should name the host: ``base`` (scheme included) when the user typed
    a scheme or the router's login is pinned to https, else the bare address (plain http is
    what every command assumes)."""
    given = getattr(args, "host", None) or os.environ.get("ROUTER_CLI_HOST") or ""
    return base if "://" in given or base.startswith("https://") else credentials.host_key(base)


def _login_fix(args: argparse.Namespace) -> str:
    """The ``router login`` that stores the missing credential, naming what the user typed."""
    flags = []
    target = C.resolve_target(args)
    host = _typed_host(args, target.base)
    if getattr(args, "host", None) or os.environ.get("ROUTER_CLI_HOST") or host != target.ip:
        flags.append(f"--host {host}")
    typed_user = getattr(args, "user", None) or os.environ.get("ROUTER_CLI_USER")
    if typed_user:
        flags.append(f"--user {typed_user}")
    return " ".join(["run `router login", *flags]) + "`"


def _credentials_row(args: argparse.Namespace, check: Check, name: str) -> bool:
    """The credentials row: is a login stored for the router answering here (by its MAC)?"""
    entry = C.resolve_target(args).entry
    user = C.resolve_user(args, entry, name)
    stored = bool(entry and user and credentials.password_for(entry.mac, name, user))
    if stored:
        fix = ""
    elif user:
        fix = _login_fix(args)
    else:  # a family with no default user (FRITZ!Box): name the box, or every router gets it
        fix = (
            f"run `router login --driver {name} --host {C.resolve_target(args).base} --user <name>`"
        )
    check(
        "router",
        "credentials",
        stored or None,
        f"{user or 'no user'}: {'stored' if stored else 'none stored'}",
        fix,
    )
    return stored


def _session_checks(args: argparse.Namespace, check: Check, base: str, name: str) -> int:
    args.driver = name  # decided: open_driver must not probe the host a second time
    args._driver_verified = name  # `judge_driver` just compared it with detection
    has_creds = _credentials_row(args, check, name)
    try:
        driver = C.open_driver(args)
        active = driver.session_active()
        if not active and has_creds:
            creds = driver.credentials() if driver.credentials else None
            if creds:
                driver.login(*creds)
                active = driver.session_active()
        check(
            "router",
            "session",
            active,
            "admin pages readable" if active else "no admin session",
            "" if active else "run `router login`",
        )
        if not active:
            return EXIT_PERMISSION
        info = driver.info()
        check(
            "router",
            "model",
            True,
            f"{drivers.label_of(info.vendor, info.model)} {info.firmware}".strip(),
        )
    except RouterCliError as exc:
        check(
            "router", "session", False, f"{exc.what}: {exc.why}" if exc.why else exc.what, exc.how
        )
        return EXIT_PERMISSION
    return EXIT_OK


def _router_checks(args: argparse.Namespace, check: Check) -> int:
    probed = _probe_host(args, check)
    if isinstance(probed, int):
        return probed
    base, found = probed
    name = _driver_checks(args, check, base, found)
    if isinstance(name, int):
        return name
    return _session_checks(args, check, base, name)
