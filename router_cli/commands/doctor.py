"""doctor — say what works, what does not, and exactly how to fix each gap.

Checks, in order: Python, the credentials file (and its permissions), the OS keyring, the
inventory database, the OUI table and icon rules, then the router itself — reachable,
recognised, whether the driver configured for the host is the one that recognises it,
credentials stored, admin session usable — and, when the host is the default gateway, whether
it is still the box the inventory knows (a swapped gateway). Every router check is a GET;
doctor never logs in unless credentials are stored for the driver that recognised the host
and the session is gone (then it logs in once, which is what every other command would do
too). A driver configured for another device than the one that answers (--driver,
ROUTER_CLI_DRIVER, or the entry saved for this host in credentials.json after the gateway
behind the address changed) is reported with its fix, and is never run against the host.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import credentials, drivers, icons, oui
from .._errors import EXIT_NETWORK, EXIT_OK, EXIT_PERMISSION, EXIT_ROUTER, RouterCliError
from ..config import default_gateway
from ..http import HttpTransport
from ..inventory import GatewayChange, GatewaySighting, Inventory, to_epoch
from ..lan import sweep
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
  driver   the driver saved for the host (credentials.json), --driver or ROUTER_CLI_DRIVER
           against the one whose GET-only probe recognises it. When they differ it is the
           stale one that is wrong (typically after the gateway behind an address changed):
           it is not run against the host, and the fix names the `router login` to run.
  gateway  the default gateway's MAC (ARP table) against the inventory's history of
           gateways: a new MAC / vendor means the router was replaced (`router discover`
           records it). Only for the host that is the default gateway.

exit codes: 0 all fine, 7 not reachable or no driver recognises the host, 8 no usable admin
session, 10 the configured driver is not the one that answers

--json prints {"ok": bool, "checks": [{"section", "check", "ok", "detail", "fix"}]}."""


Check = Callable[..., None]  # check(section, name, ok, detail, fix="")


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    p.add_argument("--host", help="router address (default: saved default, then the gateway)")
    p.add_argument("--driver", help="driver to check (default: saved for the host, then detect)")
    p.add_argument("--user", help="admin user (default: saved, then the driver's default)")
    p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    p.add_argument("--no-router", action="store_true", help="only the local checks")
    p.add_argument("--json", action="store_true", help="machine-readable report")
    args = p.parse_args(argv)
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
        routers = sorted(data["routers"])
        check(
            "local",
            "credentials",
            bool(routers) or None,
            f"{credentials.path()}: {len(routers)} router(s), default {data.get('default') or '-'}",
            "" if routers else "run `router login` (needed when no admin session is open)",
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


@dataclass(frozen=True)
class DriverVerdict:
    """What doctor concludes about the driver for a host."""

    name: str | None  # the driver the remaining checks run with; None: stop here
    ok: bool | None
    detail: str
    fix: str


def judge_driver(
    host: str,
    configured: tuple[str, str] | None,
    found: tuple[str, str] | None,
    swapped: bool,
) -> DriverVerdict:
    """Decide between the driver CONFIGURED for ``host`` (name, where it was set: --driver,
    ROUTER_CLI_DRIVER or credentials.json) and the one whose GET-only probe FOUND the host
    (name, model). A configured driver that is not the one that recognises the host is never
    run against it: its pages answer HTTP 403 and its login can lock the real device."""
    if found is None:
        if configured is None:
            return DriverVerdict(
                None,
                False,
                f"could not tell which router {host} is: no driver recognised it (GET-only probes)",
                "pass --driver (see `router drivers`)",
            )
        return DriverVerdict(configured[0], True, f"{configured[0]} (not auto-detected)", "")
    name, model = found
    if configured is None or configured[0] == name:
        return DriverVerdict(name, True, f"{name} (detected {model})", "")
    label = f"{drivers.get(name).vendor} {model}".strip()
    wrong, source = configured
    set_by = {"credentials.json": "saved for this host in credentials.json"}.get(
        source, f"set by {source}"
    )
    detail = f"{wrong} is {set_by}, but {host} is a {label} (driver {name})" + (
        " — the gateway behind this address was replaced (see gateway)" if swapped else ""
    )
    detect = f"`router detect --host {host}` shows what answers"
    if source == "credentials.json":
        user = C.DEFAULT_USERS.get(name, "admin")
        fix = (
            f"run `router login --driver {name} --host {host} --user {user}` (credentials.json "
            f"holds one entry per host and this one is for the previous device); {detect}"
        )
    elif source == "--driver":
        fix = f"drop --driver to auto-detect, or use --driver {name}; {detect}"
    else:
        fix = f"unset {source}, or set it to {name}; {detect}"
    return DriverVerdict(None, False, detail, fix)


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
            change = inv.gateway_change(mac)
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


def _judge_mac_swap(state: GatewayState, change: GatewayChange, now: float) -> _Row:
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
    if age_days > SWAP_NEWS_DAYS:
        return True, detail, ""
    return None, detail, "re-run `router login` for the new device (see driver)"


def _judge_poll(state: GatewayState, found: tuple[str, str]) -> _Row:
    """The driver that recognises the host is not the one of the inventory's last poll."""
    label = f"{drivers.get(found[0]).vendor} {found[1]}".strip()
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
        return _judge_mac_swap(state, state.change, now)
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
        check("router", "address", False, exc.what, exc.how)
        return EXIT_NETWORK
    check("router", "address", True, base)
    try:
        found = drivers.detect(HttpTransport(base, timeout=args.timeout))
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
    host = credentials.host_key(base)
    state = gateway_state(host)
    gateway = judge_gateway(state, found, time.time()) if state else None
    try:
        configured = C.configured_driver(args, base)
    except RouterCliError as exc:  # a driver name this version does not know
        check("router", "driver", False, exc.what, exc.how)
        return EXIT_NETWORK
    verdict = judge_driver(host, configured, found, swapped=bool(gateway and gateway[0] is None))
    check("router", "driver", verdict.ok, verdict.detail, verdict.fix)
    if gateway:
        check("router", "gateway", *gateway)
    if verdict.name is None:
        return EXIT_ROUTER if found else EXIT_NETWORK
    return verdict.name


def _session_checks(args: argparse.Namespace, check: Check, base: str, name: str) -> int:
    args.driver = name  # decided: open_driver must not probe the host a second time
    user = C.resolve_user(args, base, name)
    has_creds = bool(credentials.password_for(base, name, user))
    check(
        "router",
        "credentials",
        has_creds or None,
        f"{user}: {'stored' if has_creds else 'none stored'}",
        "" if has_creds else "run `router login`",
    )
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
        check("router", "model", True, f"{info.vendor} {info.model} {info.firmware}".strip())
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
