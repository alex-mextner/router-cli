"""uptime — when a router booted, and whether it restarted between two looks at it.

A router's uptime counter remembers its restarts for us. ONE reading says when the box last
booted (``taken_at - uptime``), so a restart at 03:00 shows in any reading taken afterwards,
however late, and two readings that disagree about the boot time are a restart between them.
This module is that arithmetic and nothing else: where readings come from (``router uptime``
live, the hourly ``router inventory update``) and where they are kept (the inventory's
``router_uptimes`` table) is not its business.

WHAT IT CAN AND CANNOT SAY
    - A boot time is as good as our clock and the router's counter: a few seconds.
    - Readings of one boot agree on its time within ``SAME_BOOT_S`` plus ``DRIFT`` of the time
      between them (the router's clock runs a hair off ours); a bigger disagreement is a
      restart.
    - Two restarts between two readings are one: the counter only remembers the last boot.
    - A step of THIS machine's clock between two readings (a suspend, a bad NTP fix) looks like
      a restart of every router at once.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, time, timedelta, tzinfo

# Readings of one boot name its start within this many seconds of each other: the request that
# carried the number took a moment, and the counter counts whole seconds.
SAME_BOOT_S = 90
# ... plus this share of the time between them: crystals are off by 10-100 ppm, 0.2% is ample.
DRIFT = 0.002
# Restarts whose time of day lies within this many seconds of each other are "the same time ...
CLUSTER_S = 600
# ... every day" once they fall on at least this many different days.
MIN_DAYS = 3


@dataclass(frozen=True)
class Reading:
    """What a router said its uptime was, and when (a timezone-aware time)."""

    taken_at: datetime
    uptime_s: int

    @property
    def booted_at(self) -> datetime:
        return self.taken_at - timedelta(seconds=self.uptime_s)


@dataclass(frozen=True)
class Boot:
    """One boot of a router, as its readings tell it."""

    booted_at: datetime  # from the first reading of this boot (the least drifted)
    first_seen: datetime  # the first reading that showed this boot
    last_seen: datetime  # the last one
    readings: int
    after: datetime | None  # the last reading of the boot before this one; None for the first


def _same_boot(latest: datetime, last_seen: datetime, reading: Reading) -> bool:
    """Whether ``reading`` belongs to the boot whose newest reading (at ``last_seen``) put its
    start at ``latest``."""
    gap = (reading.taken_at - last_seen).total_seconds()
    return abs((reading.booted_at - latest).total_seconds()) <= SAME_BOOT_S + DRIFT * gap


def boots(readings: Iterable[Reading]) -> list[Boot]:
    """The distinct boots the readings of ONE router show, oldest first. Each reading is
    compared with the one before it, so slow drift between days-apart readings does not look
    like a restart."""
    found: list[Boot] = []
    latest: datetime | None = None  # the boot time the newest reading of found[-1] gave
    for reading in sorted(readings, key=lambda r: r.taken_at):
        if found and latest is not None and _same_boot(latest, found[-1].last_seen, reading):
            last = found[-1]
            found[-1] = replace(last, last_seen=reading.taken_at, readings=last.readings + 1)
        else:
            before = found[-1].last_seen if found else None
            found.append(
                Boot(reading.booted_at, reading.taken_at, reading.taken_at, 1, after=before)
            )
        latest = reading.booted_at
    return found


def _second_of_day(moment: datetime) -> int:
    return moment.hour * 3600 + moment.minute * 60 + moment.second


def daily_time(moments: Sequence[datetime], tz: tzinfo | None = None) -> time | None:
    """The time of day (in ``tz``, default the local zone) that ``moments`` all cluster
    around, when there are at least ``MIN_DAYS`` of them on different days and every one lies
    within ``CLUSTER_S`` of the others (across midnight too); else None."""
    local = [m.astimezone(tz) for m in moments]
    if len({m.date() for m in local}) < MIN_DAYS:
        return None
    seconds = [_second_of_day(m) for m in local]
    # offsets from the first one, folded into (-12 h, +12 h] so that 23:58 and 00:02 are close
    offsets = sorted((s - seconds[0] + 43200) % 86400 - 43200 for s in seconds)
    if offsets[-1] - offsets[0] > CLUSTER_S:
        return None
    middle = (seconds[0] + offsets[len(offsets) // 2]) % 86400
    return time(middle // 3600, middle % 3600 // 60, middle % 60)


def clock(moment: datetime, tz: tzinfo | None = None) -> str:
    """``2026-12-16 03:00:07 +0200`` — a moment in ``tz`` (default: the local zone)."""
    return moment.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %z")
