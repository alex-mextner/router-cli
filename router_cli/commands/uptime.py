"""uptime — since when has the router been up, and has it been restarting?

Reads the router's uptime now (one cheap read; a login first when the router wants one), says
when it booted, and shows the restarts that earlier readings of the same router reveal. The
readings come from the inventory: ``router inventory update`` (the hourly timer) records one
per poll, ``--record`` adds this one. A restart is a reading whose boot time differs from the
one before it (see :mod:`router_cli.uptime`), so a restart at 03:00 is found by any reading
taken afterwards, however late.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from typing import Any

from .._errors import RouterError, UsageError
from ..durations import human_duration
from ..inventory import Inventory
from ..models import format_uptime
from ..uptime import Boot, Reading, boots, clock, daily_time
from . import _common as C

NAME = "uptime"
SUMMARY = "uptime and boot time of the router, and the restarts earlier readings show"

EPILOG = """\
prints the uptime, when the router booted and — from the readings kept in the inventory over
the last --days — each boot seen, with a note when the boots fall at the same time of day on
several days (a schedule: the router's own restart timer, a power timer, the ISP).

The readings: `router inventory update` records one per poll (run it from a timer; the hourly
one in contrib/systemd does), and --record adds this reading, e.g. from a timer of its own
for a router that is not the default one:

  router uptime                                  the default router (usually the gateway)
  router uptime --days 14 --json                 14 days of readings, machine-readable
  router uptime --host 192.168.0.20 --driver miwifi --record
                                                 a Xiaomi node (store its login first:
                                                 router login --driver miwifi --no-default
                                                 --host 192.168.0.20)

A restart is a reading whose boot time (reading time minus uptime) moved against the reading
before it. Two restarts between two readings count as one, and so does a step of this
machine's clock. Exit codes: 0 shown, 6 the driver has no uptime, 8 not logged in, 10 the router
did not report an uptime, or the driver named for the host is not the one that answers (run
`router doctor`; the fix is the `router login` it names)."""


def _days(value: float) -> float:
    if not 0 < value <= 400:
        raise UsageError(what=f"--days {value:g}", why="must be in (0, 400]", how="e.g. --days 7")
    return value


def _boot_json(boot: Boot) -> dict[str, Any]:
    return {
        "booted_at": boot.booted_at.isoformat(timespec="seconds"),
        "first_seen": boot.first_seen.isoformat(timespec="seconds"),
        "last_seen": boot.last_seen.isoformat(timespec="seconds"),
        "readings": boot.readings,
        "after": boot.after.isoformat(timespec="seconds") if boot.after else None,
    }


def _print_history(readings: int, days: float, recent: list[Boot], daily: str | None) -> None:
    if readings <= 1:
        print(
            "history    no earlier readings: `router inventory update` (the hourly timer) "
            "records one per poll, `router uptime --record` adds this one"
        )
        return
    window = f"{readings} readings in the last {days:g} days"
    if not recent:
        print(f"history    {window}: no boot")
        return
    times = ", ".join(clock(b.booted_at) for b in recent)
    print(f"history    {window}: {len(recent)} boot(s), at {times}")
    if daily:
        print(
            f"pattern    the boots fall around {daily} on {len(recent)} different days: a "
            "schedule? (the router's own restart timer, a power timer, the ISP)"
        )


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    C.add_router_args(p, positional=True, all_=True)
    p.add_argument("--days", type=float, default=7.0, help="how far back the readings go (7)")
    p.add_argument(
        "--record",
        action="store_true",
        help="keep this reading in the inventory (as `router inventory update` does per poll)",
    )
    args = p.parse_args(argv)
    return C.for_each_router(args, _one) if args.all else _one(args)


def _one(args: argparse.Namespace) -> int:
    days = _days(args.days)
    driver = C.open_driver(args)
    seconds = driver.uptime_s()
    taken_at = datetime.now(UTC).replace(microsecond=0)
    host = driver.bare_host
    if seconds is None:
        raise RouterError(
            what=f"the {driver.name} router at {host} did not report its uptime",
            why="the page that carries it has no uptime figure",
            how="`router status --json` shows what it does report",
        )
    live = Reading(taken_at, seconds)
    since = taken_at - timedelta(days=days)
    with Inventory() as inv:
        if args.record:
            inv.record_uptime(host, seconds, at=taken_at.isoformat())
        readings = inv.uptime_readings(host, since)
    if live not in readings:
        readings.append(live)
    seen = boots(readings)
    recent = [b for b in seen if b.booted_at >= since]
    at = daily_time([b.booted_at for b in recent])
    daily = at.strftime("%H:%M") if at else None
    if args.json:
        C.emit_json(
            {
                "host": host,
                "driver": driver.name,
                "taken_at": taken_at.isoformat(),
                "uptime_s": seconds,
                "uptime_text": format_uptime(seconds),
                "booted_at": live.booted_at.isoformat(),
                "recorded": args.record,
                "history": {
                    "days": days,
                    "readings": len(readings),
                    "boots": [_boot_json(b) for b in seen],
                    "restarts": len(recent),
                    "daily_at": daily,
                },
            }
        )
        return 0
    print(f"{host}  ({driver.name})")
    print(f"uptime     {format_uptime(seconds)}")
    print(f"booted     {clock(live.booted_at)}  ({human_duration(seconds)} ago)")
    _print_history(len(readings), days, recent, daily)
    return 0
