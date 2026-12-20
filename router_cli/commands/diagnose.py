"""diagnose — one read-only report on why this network misbehaves: what, how sure, what next.

    router diagnose [--since 7d] [--no-active] [--no-login] [--iface IF] [--target IP ...]
                    [--fail-on warning|critical] [--json]

Gathers what this host can see (route, NIC, journal, DHCP lease, neighbour table, the local
inventory) and, unless ``--no-active``, probes (ICMP bursts, DNS queries, one DHCPDISCOVER,
a few pings to factory-default router addresses), then ranks the findings: severity, then
CONFIRMED before INFERRED, then newest evidence. Every finding carries its evidence
(timestamps and quoted lines), whether it is CONFIRMED or INFERRED, the cheapest next check
and whether the owner has to act. The checks live in :mod:`router_cli.diagnostics`; the JSON
schema and the finding catalogue are in ``docs/diagnose.md``.

Stored credentials (``router login``) add evidence, never a requirement: with a credential
stored for exactly the gateway (and, through the mesh module, for a Xiaomi node) the device
is asked for its uptime, WAN and optics state, LAN DHCP server and Wi-Fi radios (Huawei
HG8xxx; any driver's ``status()``) or mode and uptime (Xiaomi) — one login each, read-only,
logged out again. Without credentials nothing is asked and nothing is reported missing. An
uptime a device reports is also kept in the inventory (an inventory that exists; this command
never creates one), next to the readings ``router inventory update`` takes hourly, so
``router uptime`` can tell the restarts apart.

Adapter to sibling modules — the one place in this command that knows them. It expects the
interface below; every part is optional and a missing part degrades to the inventory-only
checks of :mod:`router_cli.diagnostics.check_inventory`, whose findings say so in ``source``:

``router_cli.drivers.miwifi.mesh_health(*, timeout=..., budget=..., login=..., ...) -> report``
    ``report.nodes``      one row per Xiaomi node (``ip``, ``reachable``, ``mode`` "ap" |
                          "router" | "unknown", ``uptime_s`` with a login, ``model``, ``name``)
    ``report.findings``   each with ``code``, ``severity`` (critical | warning | info),
                          ``title``, ``evidence`` (list of str), ``confidence``
                          (CONFIRMED | INFERRED) and ``next_check``
    Called only with active probes (it sends GETs to each node) and only when the inventory
    exists, so the inventory is never created as a side effect. ``login=True`` makes it open
    one admin session per node that has a password stored for exactly that node.
``router_cli.inventory.Inventory.gateway_change(mac) -> change | None``
    ``change.mac``, ``change.vendor``, ``change.previous`` (``mac``, ``vendor``,
    ``last_seen``) or None, and ``change.recorded``. Read from the existing inventory only.
``router_cli.drivers.get(name)`` and ``driver.status()`` / ``driver.read_area(name)``
    The stored driver of the gateway, opened with the stored password: ``status().uptime_s``,
    ``status().extra["wan_connections" | "optical" | "unavailable"]``, ``read_area("dhcp" |
    "wifi-2g" | "wifi-5g")``. A page that differs is noted and skipped; a refused login is one
    attempt (a lockout counter is never spent twice) reported as a degraded check.

Exit codes: 0 once the diagnosis completed (the findings are the output, not a failure);
9 with ``--fail-on`` when a finding at least that severe exists; 2 for a bad argument.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import ipaddress
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

from .. import config, credentials, drivers, oui, routers
from .._errors import (
    EXIT_FINDINGS,
    EXIT_OK,
    RouterCliError,
    RouterError,
    UnsupportedError,
    UsageError,
)
from ..diagnostics import devices
from ..diagnostics.checks import run_checks
from ..diagnostics.collect import Options, Probes, collect
from ..diagnostics.facts import Contributed, Facts
from ..diagnostics.findings import (
    CheckStatus,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
    capped,
    iso,
)
from ..diagnostics.system import RealSystem, System
from ..drivers.base import BaseDriver
from ..http import HttpTransport, normalize_base
from ..inventory import Inventory
from . import _common as C

NAME = "diagnose"
SUMMARY = "ranked, read-only diagnosis of this network: findings with evidence and next checks"

EPILOG = """\
Read-only. Passive sources: the default route, the NIC (sysfs, ethtool), the kernel and
NetworkManager journal (`journalctl`; needs the `adm`/`systemd-journal` group for the kernel's
lines), the DHCP lease, the neighbour table and the local inventory (never created).
Active probes (skipped with --no-active, which sends nothing at all): ICMP bursts to the
gateway, the DHCP server, LAN resolvers, mesh nodes and 1.1.1.1; DNS queries; a few pings to
the addresses routers use out of the box (192.168.31.1, 192.168.1.1, ...); one DHCPDISCOVER
(it only asks; nothing is configured).

Stored credentials (`router login`) add evidence: with a password stored for the gateway the
report also has its uptime (a restart inside a link drop is the cause of that drop), WAN and
optical state, LAN DHCP server on/off and Wi-Fi radios; with one stored for a Xiaomi node, its
mode and uptime. One login per device, read-only, logged out again; a Huawei login ends other
sessions of that account (an open browser tab is logged out). No credentials stored: nothing
is asked. --no-login skips the logins, --no-active skips them too. The uptimes they read are
kept in the inventory (when there is one), where `router uptime` finds the restarts in them.

Each finding has a severity (critical, warning, info), CONFIRMED (observed) or INFERRED
(concluded), the evidence with timestamps, the cheapest next check, and whether you have to
act. The DHCP probe needs UDP port 68: without root it is reported as limited, not failed
(`sudo -E router diagnose` runs it once).

exit codes: 0 diagnosis completed; 9 with --fail-on a finding at least that severe exists;
2 bad argument. The JSON schema is in docs/diagnose.md."""

MESH_TIMEOUT_S = 4.0
MESH_BUDGET_S = 12.0
LOGIN_TIMEOUT_S = 8.0
GATEWAY_RADIOS = {"wifi-2g": "2.4GHz", "wifi-5g": "5GHz"}
GATEWAY_AREAS = ("dhcp", *GATEWAY_RADIOS)

_SEVERITIES: dict[str, Severity] = {
    "critical": "critical",
    "error": "critical",
    "high": "critical",
    "warning": "warning",
    "warn": "warning",
    "medium": "warning",
    "info": "info",
    "low": "info",
}
_RANK = {"info": 0, "warning": 1, "critical": 2}


# ── the adapter to sibling modules ───────────────────────────────────────────
class _SiblingFinding(Protocol):
    @property
    def code(self) -> str: ...
    @property
    def severity(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def evidence(self) -> Sequence[str]: ...
    @property
    def confidence(self) -> str: ...
    @property
    def next_check(self) -> str: ...


class _MeshReport(Protocol):
    @property
    def nodes(self) -> Sequence[devices.MeshNodeLike]: ...
    @property
    def findings(self) -> Sequence[_SiblingFinding]: ...


class _Sighting(Protocol):
    @property
    def mac(self) -> str: ...
    @property
    def vendor(self) -> str | None: ...
    @property
    def last_seen(self) -> str: ...


class _Change(Protocol):
    @property
    def mac(self) -> str: ...
    @property
    def vendor(self) -> str | None: ...
    @property
    def previous(self) -> _Sighting | None: ...
    @property
    def recorded(self) -> bool: ...


class _History(Protocol):
    def gateway_change(self, mac: str | None) -> _Change | None: ...
    def close(self) -> None: ...


Adapter = Callable[[Facts, Path | None, bool], Contributed]


def adapt_siblings(facts: Facts, inventory: Path | None, login: bool) -> Contributed:
    """What the mesh, inventory and driver modules know, as findings and device reports."""
    contributed = Contributed()
    exists = inventory is not None and inventory.exists()
    if facts.active and exists:
        contributed.mesh = _mesh_findings(contributed, login)
    if inventory is not None and exists:
        contributed.gateway = _gateway_findings(facts, inventory)
    contributed.notes.append(_read_devices(facts, contributed, login))
    if inventory is not None and exists:
        _remember_uptimes(facts, inventory, contributed.devices)
    return contributed


def _remember_uptimes(
    facts: Facts, inventory: Path, reports: Sequence[devices.DeviceReport]
) -> None:
    """Keep the uptimes this run read where ``router inventory update`` keeps its own, so
    ``router uptime`` finds a restart in them. The inventory is only appended to, never
    created here, and a diagnosis never fails over it."""
    taken = {r.address: r.uptime_s for r in reports if r.address and r.uptime_s is not None}
    if not taken:
        return
    try:
        with Inventory(inventory) as inv:
            for host, seconds in taken.items():
                inv.record_uptime(host, seconds, at=facts.now.isoformat())
    except (sqlite3.Error, OSError):
        return


def _sibling_finding(raw: _SiblingFinding, prefix: str, source: str) -> Finding:
    severity = _SEVERITIES.get(raw.severity.lower(), "warning")
    confidence: Confidence = "CONFIRMED" if raw.confidence.upper() == "CONFIRMED" else "INFERRED"
    lines = [raw.evidence] if isinstance(raw.evidence, str) else list(raw.evidence)
    return Finding(
        id=raw.code if "." in raw.code else f"{prefix}.{raw.code}",
        severity=severity,
        title=raw.title,
        evidence=capped([Evidence(text=line, source=source) for line in lines], "lines"),
        confidence=confidence,
        next_check=raw.next_check,
        owner_must_act=severity != "info",
        source=source,
    )


def _mesh_findings(contributed: Contributed, login: bool) -> list[Finding] | None:
    try:
        module = importlib.import_module("router_cli.drivers.miwifi")
    except ImportError:
        return None
    health: Callable[..., _MeshReport] | None = getattr(module, "mesh_health", None)
    if health is None:
        return None
    wanted = {"timeout": MESH_TIMEOUT_S, "budget": MESH_BUDGET_S, "login": login}
    accepted = inspect.signature(health).parameters
    try:
        report = health(**{k: v for k, v in wanted.items() if k in accepted})
    except RouterCliError as exc:
        contributed.notes.append(CheckStatus("mesh-health", "unavailable", exc.what))
        return None
    detail = f"{len(report.nodes)} Xiaomi node(s) probed"
    contributed.notes.append(CheckStatus("mesh-health", "ran", detail))
    reports = (devices.mesh_node_report(node) for node in report.nodes)
    contributed.devices += [r for r in reports if r is not None]
    return [_sibling_finding(raw, "mesh", "mesh-health") for raw in report.findings]


def _gateway_findings(facts: Facts, inventory: Path) -> list[Finding] | None:
    mac = facts.gateway_mac
    try:
        module = importlib.import_module("router_cli.inventory")
    except ImportError:
        return None
    opener: Callable[[Path], _History] | None = getattr(module, "Inventory", None)
    if opener is None or mac is None or not hasattr(opener, "gateway_change"):
        return None
    try:
        history = opener(inventory)
    except sqlite3.Error:
        return None
    try:
        change = history.gateway_change(mac)
    finally:
        history.close()
    return [] if change is None else [_swap_finding(facts, change)]


def _swap_finding(facts: Facts, change: _Change) -> Finding:
    gateway = facts.gateway or "the gateway"
    previous = change.previous
    old = previous.vendor if previous else None
    changed = old and change.vendor and old != change.vendor
    brand = f" from {old} to {change.vendor}" if changed else ""
    lines = [
        Evidence(
            f"{gateway} answers ARP from {change.mac} ({change.vendor or 'unknown vendor'}) now",
            at=iso(facts.now),
            source="ip neigh",
        )
    ]
    if previous is not None:
        lines.append(
            Evidence(
                f"the inventory's gateway history: {previous.mac} "
                f"({previous.vendor or 'unknown vendor'}), last seen as the gateway "
                f"{previous.last_seen or 'at an unknown time'}",
                source="inventory-history",
            )
        )
    seen = "has" if change.recorded else "has not yet"
    lines.append(
        Evidence(
            f"a `router discover` sweep {seen} recorded the new box as the gateway",
            source="inventory-history",
        )
    )
    return Finding(
        id="gateway.swapped",
        severity="info" if change.recorded else "warning",
        title=f"The gateway {gateway} is a different device now{brand}: the box was replaced",
        evidence=tuple(lines),
        confidence="CONFIRMED",
        next_check=f"`router detect --host {gateway}` identifies it (no login); `router doctor` "
        "shows which driver is configured; `router discover` refreshes the inventory",
        source="inventory-history",
    )


# ── devices read with a stored credential ────────────────────────────────────
def _area(driver: BaseDriver, name: str, unavailable: list[str]) -> Mapping[str, object] | None:
    if name not in driver.areas:
        return None
    try:
        return driver.read_area(name)
    except (RouterError, UnsupportedError) as exc:  # a page that differs: say so, keep the rest
        unavailable.append(f"{name}: {exc.what}")
        return None


def _gateway_report(facts: Facts, driver: BaseDriver) -> devices.DeviceReport:
    status = driver.status()  # the one login; a refusal raises before any page is asked again
    unavailable = [str(item) for item in status.extra.get("unavailable") or ()]
    found = {name: _area(driver, name, unavailable) for name in GATEWAY_AREAS}
    router = status.router
    name = f"{router.vendor or driver.vendor} {router.model}".strip()
    return devices.gateway_report(
        address=facts.gateway or "",
        label=f"{name or driver.title} at {facts.gateway}",
        driver=driver.name,
        uptime_s=status.uptime_s,
        wan_ip=status.wan.ipv4 if status.wan else None,
        connections=status.extra.get("wan_connections") or (),
        optical=status.extra.get("optical"),
        dhcp=found["dhcp"],
        radios={band: data for area, band in GATEWAY_RADIOS.items() if (data := found[area])},
        unavailable=unavailable,
    )


def _not_this_box(driver: str, host: str, transport: HttpTransport) -> UnsupportedError:
    """The stored driver does not recognise the device at ``host``. Say what does — the
    verdict and the ``router login`` that fixes it, as ``router doctor`` words them — and that
    the stored password was not tried."""
    try:
        found = drivers.detect(transport)
    except RouterCliError:
        found = None
    verdict = C.judge_driver(host, (driver, "credentials.json"), found, swapped=False)
    if verdict.name is None:  # another driver recognises it: the gateway was replaced
        return UnsupportedError(
            what=verdict.detail,
            why="the stored credential belongs to the old device and was not tried",
            how=verdict.fix,
        )
    return UnsupportedError(
        what=f"the stored driver {driver} is not what answers at {host}",
        why="its GET-only detection does not recognise the device there, so the stored "
        "credential was not tried",
        how=f"`router detect --host {host}` names the driver; `router login --driver <it> "
        f"--host {host}` stores a credential for the new box",
    )


def _read_stored(facts: Facts, host: str) -> devices.DeviceReport | None:
    saved = routers.entry_for_host(host)  # the login of the router with the MAC answering there
    base = saved.base_for(host) if saved else normalize_base(host)
    if saved is None or not saved.driver:
        return None
    cls = drivers.get(saved.driver)
    user = saved.username or C.default_user(cls.name)
    secret = credentials.password_for(saved.mac, cls.name, user) if user else None
    if not secret:
        return None
    transport = HttpTransport(base, timeout=LOGIN_TIMEOUT_S)
    if cls.probe(transport) is None:  # GET-only; a password is never tried on another box
        raise _not_this_box(cls.name, host, transport)
    pair = (user, secret)
    driver = cls(transport, lambda: pair)
    try:
        return _gateway_report(facts, driver)
    finally:
        driver.end_session()


def _read_devices(facts: Facts, contributed: Contributed, login: bool) -> CheckStatus:
    """Read the gateway with its stored credential; the status of every login attempt."""
    if not facts.active:
        return CheckStatus("device-login", "skipped", "--no-active: no login was attempted")
    if not login:
        return CheckStatus("device-login", "skipped", "--no-login: no login was attempted")
    problem = None
    try:
        report = _read_stored(facts, facts.gateway) if facts.gateway else None
    except RouterCliError as exc:
        fix = f" (fix: {exc.how})" if exc.how else ""
        report, problem = None, f"gateway {facts.gateway}: {exc.what}{fix}"
    if report is not None:
        contributed.devices.insert(0, report)
    read = [d.label for d in contributed.devices if d.uptime_s is not None]
    if problem:
        return CheckStatus("device-login", "degraded", f"{problem}; the other checks still ran")
    if read:
        return CheckStatus(
            "device-login", "ran", f"read with stored credentials: {'; '.join(read)}"
        )
    return CheckStatus(
        "device-login",
        "skipped",
        "no credential is stored for the gateway or a mesh node (`router login` stores one)",
    )


# ── arguments ────────────────────────────────────────────────────────────────
def _parser() -> argparse.ArgumentParser:
    p = C.parser(NAME, SUMMARY, EPILOG)
    p.add_argument(
        "--since",
        default="7d",
        metavar="AGE",
        help="how far back to read the journal: 30m, 24h, 7d, 2w (default: 7d)",
    )
    p.add_argument(
        "--no-active",
        action="store_true",
        help="send nothing: no ping, DNS query, DHCPDISCOVER or login; read only what the host has",
    )
    p.add_argument(
        "--no-login",
        action="store_true",
        help="do not log in to the gateway or a node with a stored credential (a Huawei "
        "login ends other sessions of that account)",
    )
    p.add_argument(
        "--iface", metavar="IF", help="interface to diagnose (default: the default route's)"
    )
    p.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="IP",
        help="also ping this address and report it when it is down (repeatable)",
    )
    p.add_argument(
        "--fail-on",
        choices=("warning", "critical"),
        help="exit 9 when a finding at least this severe exists (default: exit 0 whenever the "
        "diagnosis completed)",
    )
    p.add_argument("--json", action="store_true", help="machine-readable report (docs/diagnose.md)")
    return p


def _window(text: str) -> timedelta:
    from ..inventory import parse_since

    try:
        window = parse_since(text)
    except UsageError as exc:
        raise _bad_since(text) from exc
    if window <= timedelta(0):
        raise _bad_since(text)
    return window


def _bad_since(text: str) -> UsageError:
    return UsageError(
        what=f"--since {text!r}",
        why="expected a positive age such as 30m, 24h, 3d or 2w",
        how="for example `router diagnose --since 7d`",
    )


def _targets(values: list[str]) -> tuple[str, ...]:
    for value in values:
        try:
            ipaddress.IPv4Address(value)
        except ValueError as exc:
            raise UsageError(
                what=f"--target {value!r}",
                why="not an IPv4 address",
                how="give an address such as 192.168.0.39",
            ) from exc
    return tuple(dict.fromkeys(values))


# ── output ───────────────────────────────────────────────────────────────────
def _stamp(at: str | None) -> str:
    if at is None:
        return ""
    try:
        return datetime.fromisoformat(at).strftime("%Y-%m-%d %H:%M:%S") + "  "
    except ValueError:
        return f"{at}  "


def _header(report: Report) -> list[str]:
    net = report.network
    counts = report.summary()
    mode = "active probes on" if report.active else "passive (--no-active)"
    out = [
        f"router diagnose  {report.generated_at.strftime('%Y-%m-%d %H:%M:%S %z')}  "
        f"journal: last {report.since}  {mode}"
    ]
    if net.get("interface"):
        out.append(
            f"network: {net['interface']} {net.get('address') or '?'} in "
            f"{net.get('subnet') or '?'}, gateway {net.get('gateway') or '?'}"
            + (f" ({net['gateway_mac']})" if net.get("gateway_mac") else "")
        )
    else:
        out.append("network: no default-route interface found")
    out.append(f"{counts['critical']} critical, {counts['warning']} warning, {counts['info']} info")
    return out


def _finding_lines(number: int, finding: Finding) -> list[str]:
    head = f"#{number}  {finding.severity.upper():<8} {finding.confidence:<9} {finding.id}"
    if finding.source != "diagnose":
        head += f"  (source: {finding.source})"
    lines = [head, f"    {finding.title}", "    evidence:"]
    lines += [f"      - {_stamp(e.at)}{e.text}  [{e.source}]" for e in finding.evidence]
    lines.append(f"    next check: {finding.next_check}")
    if finding.owner_must_act:
        lines.append("    needs you: something outside router-cli has to change")
    return lines


def render(report: Report) -> str:
    out = _header(report)
    findings = report.ranked()
    if not findings:
        out += ["", "No findings: the checks that ran found nothing wrong."]
    for number, finding in enumerate(findings, start=1):
        out += ["", *_finding_lines(number, finding)]
    out += ["", "checks:"]
    out += [f"  {c.name:<17} {c.status:<11} {c.detail}".rstrip() for c in report.checks]
    return "\n".join(out)


def _network_dict(facts: Facts) -> dict[str, str | None]:
    return {
        "interface": facts.iface,
        "address": facts.local_ip,
        "subnet": str(facts.network) if facts.network else None,
        "gateway": facts.gateway,
        "gateway_mac": facts.gateway_mac,
    }


def exit_code(report: Report, fail_on: str | None) -> int:
    if fail_on is None:
        return EXIT_OK
    worst = max((_RANK[f.severity] for f in report.findings), default=-1)
    return EXIT_FINDINGS if worst >= _RANK[fail_on] else EXIT_OK


def execute(
    argv: list[str],
    *,
    system: System,
    probes: Probes,
    adapter: Adapter = adapt_siblings,
) -> int:
    """``run`` with the host, the probes and the adapter handed in (tests pass fakes)."""
    args = _parser().parse_args(argv)
    window = _window(args.since)
    options = Options(
        window=window,
        active=not args.no_active,
        iface=args.iface,
        targets=_targets(args.target),
        inventory=config.db_path(),
    )
    facts = collect(system, probes, options, oui.vendor)
    contributed = adapter(facts, options.inventory, not args.no_login)
    statuses, findings = run_checks(facts, contributed)
    report = Report(
        generated_at=facts.now,
        since=args.since,
        active=facts.active,
        network=_network_dict(facts),
        checks=statuses,
        findings=findings,
    )
    if args.json:
        C.emit_json(report.to_dict())
    else:
        print(render(report))
    return exit_code(report, args.fail_on)


def run(argv: list[str]) -> int:
    return execute(argv, system=RealSystem(), probes=Probes())
