"""watch — a bounded foreground probe log: what stops answering, when, and does it repeat?

    router watch [--for 10m] [--interval 5] [--log PATH | --no-log] [--target IP ...]
                 [--iface IF] [--json]
    router watch --summarize PATH [--json]

Every ``--interval`` seconds, for ``--for``, this probes in parallel: one ICMP echo to the
gateway, 1.1.1.1, the DHCP server, LAN resolvers, mesh nodes and every ``--target``; one DNS
query to the local stub and the first upstream resolver; and the NIC's carrier (sysfs). Each
probe is one line ``{"ts", "target", "ok", "rtt"}`` appended to the log
(``<data dir>/watch.jsonl`` unless ``--log``/``--no-log``). Transitions print to stderr as they
happen; on exit (the time is up, Ctrl-C or SIGTERM: always a clean summary, exit 0) the
summary lists per-target loss and latency, the outages, which targets failed TOGETHER (the
shallowest failed layer is the common cause) and, from the whole log history, outages that
recur at the same time of day. ``--summarize PATH`` analyses a log without probing.
No daemon: run it by hand around the time of a problem, or from a timer. The log, its
format and the summary schema are described in ``docs/diagnose.md``.

Exit codes: 0 (also after Ctrl-C); 2 bad argument; 5 ``--summarize`` file missing or nothing
to watch. The probes are ICMP, DNS and sysfs reads only: no HTTP, no login.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import signal
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from types import FrameType
from typing import IO, NoReturn

from .. import config
from .._errors import EXIT_OK, MissingTargetError, UsageError
from ..diagnostics import hostnet, outages
from ..diagnostics.collect import PING_INTERVAL_S, Options, Probes, host_facts, probe_roles
from ..diagnostics.facts import DNS_NAMES, Facts, clock
from ..diagnostics.probes import DnsAnswer, PingStats
from ..diagnostics.system import RealSystem, System
from ..durations import human_duration
from . import _common as C

NAME = "watch"
SUMMARY = "bounded probe log of the gateway, internet, DNS and link, with an outage summary"

EPILOG = """\
Probes ICMP, DNS and the NIC's carrier only (never HTTP, no login). Run it around the time of
a problem; Ctrl-C ends it with the summary. The log grows by one line per probe; delete or
rotate it when it gets big. `router watch --summarize PATH` re-reads a log.

exit codes: 0 (also after Ctrl-C); 2 bad argument; 5 log missing / nothing to watch."""

MAX_DURATION = timedelta(hours=24)
MIN_INTERVAL_S = 1.0
DNS_TIMEOUT_S = 2.0
_KINDS = {
    "gateway": "gateway",
    "internet": "internet",
    "dhcp-server": "dhcp-server",
    "dns": "resolver",
    "mesh-node": "node",
    "target": "target",
}


@dataclass(frozen=True)
class Plan:
    pings: dict[str, str]  # log target -> address to ping
    resolvers: dict[str, str]  # log target -> resolver to query
    iface: str | None  # whose carrier to read


def build_plan(facts: Facts, extra: tuple[str, ...]) -> Plan:
    pings = {f"{_KINDS[role]}:{ip}": ip for ip, role in probe_roles(facts, extra).items()}
    found = facts.resolvers
    servers = [
        *([found.stub] if found and found.stub else []),
        *(found.upstream[:1] if found else ()),
    ]
    return Plan(pings, {f"dns:{server}": server for server in servers}, facts.iface)


# ── arguments ────────────────────────────────────────────────────────────────
def _parser() -> argparse.ArgumentParser:
    p = C.parser(NAME, SUMMARY, EPILOG)
    p.add_argument(
        "--for",
        dest="duration",
        default="10m",
        metavar="TIME",
        help="how long to watch: 90s, 10m, 2h (default: 10m; at most 24h)",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="seconds between probe rounds (default: 5; at least 1)",
    )
    p.add_argument(
        "--log", metavar="PATH", help="append the probes here (default: <data dir>/watch.jsonl)"
    )
    p.add_argument(
        "--no-log", action="store_true", help="do not write a log, only summarise this run"
    )
    p.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="IP",
        help="also watch this address (repeatable)",
    )
    p.add_argument(
        "--iface", metavar="IF", help="interface to watch (default: the default route's)"
    )
    p.add_argument(
        "--summarize",
        metavar="PATH",
        help="do not probe: analyse this log (outages, simultaneous outages, recurring times)",
    )
    p.add_argument(
        "--json", action="store_true", help="machine-readable summary (docs/diagnose.md)"
    )
    return p


def _duration(text: str) -> timedelta:
    from ..inventory import parse_since

    bad = UsageError(
        what=f"--for {text!r}",
        why="expected a time between 1 second and 24 hours, such as 90s, 10m or 2h",
        how="for example `router watch --for 20s --interval 2`",
    )
    try:
        value = parse_since(text)
    except UsageError as exc:
        raise bad from exc
    if not timedelta(seconds=1) <= value <= MAX_DURATION:
        raise bad
    return value


def _interval(value: float) -> float:
    if value < MIN_INTERVAL_S or value != value:  # NaN is not a number of seconds
        raise UsageError(
            what=f"--interval {value}",
            why=f"probing more often than every {MIN_INTERVAL_S:g} s is a flood, not a watch",
            how="use 1 or more, for example --interval 5",
        )
    return value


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


# ── sampling ─────────────────────────────────────────────────────────────────
def _ping_sample(at: datetime, target: str, stats: PingStats) -> outages.Sample:
    if stats.alive:
        return outages.Sample(at, target, True, stats.rtts_ms[0])
    return outages.Sample(at, target, False, None, stats.error or "timeout")


def _dns_sample(at: datetime, target: str, answer: DnsAnswer) -> outages.Sample:
    if answer.ok:
        return outages.Sample(at, target, True, answer.rtt_ms)
    return outages.Sample(at, target, False, None, answer.error or "failed")


def _carrier_sample(system: System, at: datetime, iface: str) -> outages.Sample:
    state = hostnet.link_state(system, iface)
    if state.carrier is True:
        return outages.Sample(at, f"carrier:{iface}", True)
    why = f"carrier {state.carrier}, operstate {state.operstate}"
    return outages.Sample(at, f"carrier:{iface}", False, None, why)


def _round(
    pool: ThreadPoolExecutor,
    system: System,
    probes: Probes,
    plan: Plan,
    number: int,
    interval_s: float,
) -> list[outages.Sample]:
    at = system.now()
    timeout = min(1.0, interval_s * 0.8)
    name = DNS_NAMES[number % len(DNS_NAMES)]
    pings = {
        target: pool.submit(
            probes.ping,
            address,
            system=system,
            count=1,
            interval=PING_INTERVAL_S,
            timeout=timeout,
            iface=plan.iface,
            on_link=False,
        )
        for target, address in plan.pings.items()
    }
    queries = {
        target: pool.submit(probes.query, server, name, timeout=DNS_TIMEOUT_S)
        for target, server in plan.resolvers.items()
    }
    found = [_carrier_sample(system, at, plan.iface)] if plan.iface else []
    found += [_ping_sample(at, target, job.result()) for target, job in pings.items()]
    found += [_dns_sample(at, target, job.result()) for target, job in queries.items()]
    return found


@dataclass
class _Line:
    failures: int = 0
    since: datetime | None = None
    down: bool = False


@dataclass
class Announcer:
    """Prints a target going down (two failed probes in a row; one for the carrier) and up."""

    notify: Callable[[str], None]
    lines: dict[str, _Line] = field(default_factory=dict)

    def see(self, sample: outages.Sample) -> None:
        line = self.lines.setdefault(sample.target, _Line())
        if sample.ok:
            if line.down and line.since is not None:
                after = human_duration((sample.ts - line.since).total_seconds())
                self.notify(f"{clock(sample.ts)} UP    {sample.target} after {after}")
            line.failures, line.since, line.down = 0, None, False
            return
        line.since = line.since or sample.ts
        line.failures += 1
        need = 1 if outages.kind(sample.target) == "carrier" else outages.MIN_FAILURES
        if not line.down and line.failures >= need:
            line.down = True
            why = f" ({sample.err})" if sample.err else ""
            self.notify(f"{clock(line.since)} DOWN  {sample.target}{why}")


def _watch(
    system: System,
    probes: Probes,
    plan: Plan,
    *,
    duration_s: float,
    interval_s: float,
    write: Callable[[list[outages.Sample]], None],
    notify: Callable[[str], None],
) -> list[outages.Sample]:
    """Probe every ``interval_s`` until ``duration_s`` is up or the user interrupts."""
    start = system.monotonic()
    announcer = Announcer(notify)
    collected: list[outages.Sample] = []
    workers = max(4, len(plan.pings) + len(plan.resolvers))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        number = 0
        try:
            while True:
                batch = _round(pool, system, probes, plan, number, interval_s)
                for sample in batch:
                    announcer.see(sample)
                collected += batch
                write(batch)
                number += 1
                wake = start + number * interval_s
                if wake >= start + duration_s:
                    break
                system.sleep(max(0.0, wake - system.monotonic()))
        except KeyboardInterrupt:
            notify("interrupted: summarising what was collected")
    return collected


@contextlib.contextmanager
def _sigterm_as_interrupt() -> Iterator[None]:
    """SIGTERM ends a watch like Ctrl-C does: with its summary."""

    def stop(signum: int, frame: FrameType | None) -> NoReturn:
        raise KeyboardInterrupt

    try:
        previous = signal.signal(signal.SIGTERM, stop)
    except ValueError:  # not the main thread: there is nothing to install
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


# ── the log ──────────────────────────────────────────────────────────────────
def _history(path: Path | None) -> tuple[list[outages.Sample], int]:
    if path is None or not path.exists():
        return [], 0
    try:
        return outages.parse_log(path.read_text("utf-8", errors="replace"))
    except OSError as exc:
        raise UsageError(
            what=f"cannot read the log {path}",
            why=exc.strerror or str(exc),
            how="fix the permissions or pick another --log path",
        ) from exc


def _open_log(path: Path | None) -> IO[str] | None:
    if path is None:
        return None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return path.open("a", encoding="utf-8")
    except OSError as exc:
        raise UsageError(
            what=f"cannot write the log {path}",
            why=exc.strerror or str(exc),
            how="pick a writable --log path, or use --no-log",
        ) from exc


def _print_summary(summary: outages.Summary, log: Path | None, as_json: bool) -> None:
    shown = str(log) if log is not None else None
    if as_json:
        C.emit_json(outages.to_dict(summary, shown))
    else:
        print(outages.render(summary, shown))


def _summarize_file(path: Path, now: datetime, as_json: bool) -> int:
    if not path.is_file():
        raise MissingTargetError(
            what=f"no such log: {path}",
            why="`router watch --summarize` reads a log written by `router watch`",
            how="run `router watch --for 10m` first, or pass the right path",
        )
    samples, skipped = _history(path)
    _print_summary(outages.summarize(samples, samples, now, skipped), path, as_json)
    return EXIT_OK


def execute(
    argv: list[str], *, system: System, probes: Probes, notify: Callable[[str], None]
) -> int:
    """``run`` with the host, the probes and the live-output sink handed in (tests pass fakes)."""
    args = _parser().parse_args(argv)
    if args.summarize is not None:
        return _summarize_file(Path(args.summarize), system.now(), args.json)
    duration = _duration(args.duration)
    interval = _interval(args.interval)
    extra = _targets(args.target)
    log = None if args.no_log else Path(args.log) if args.log else config.data_dir() / "watch.jsonl"
    options = Options(
        window=timedelta(0),
        active=True,
        iface=args.iface,
        targets=extra,
        inventory=config.db_path(),
    )
    plan = build_plan(host_facts(system, options), extra)
    history, skipped = _history(log)
    handle = _open_log(log)
    notify(
        f"watching {len(plan.pings) + len(plan.resolvers) + 1} target(s) for "
        f"{human_duration(duration.total_seconds())}, every {interval:g} s"
        + (f"; log {log}" if log else "")
    )

    def write(batch: list[outages.Sample]) -> None:
        if handle is not None:
            handle.write("".join(outages.encode(s) + "\n" for s in batch))
            handle.flush()

    try:
        with _sigterm_as_interrupt():
            run_samples = _watch(
                system,
                probes,
                plan,
                duration_s=duration.total_seconds(),
                interval_s=interval,
                write=write,
                notify=notify,
            )
    finally:
        if handle is not None:
            handle.close()
    summary = outages.summarize(run_samples, [*history, *run_samples], system.now(), skipped)
    _print_summary(summary, log, args.json)
    return EXIT_OK


def _stderr(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def run(argv: list[str]) -> int:
    return execute(argv, system=RealSystem(), probes=Probes(), notify=_stderr)
