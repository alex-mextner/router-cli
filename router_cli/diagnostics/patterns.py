"""patterns — recurrence and bursts in a list of moments.

``find_recurrence`` answers "does this keep happening at the same time of day?" — the
signature of something scheduled (a nightly reboot of the device on the other end of the
cable). Time of day is read on the clock each timestamp carries (its own UTC offset), so a
03:00 job stays at 03:00 across a daylight-saving change; the circle of the day is cut at
its widest empty stretch, so 23:59:58 and 00:00:03 can belong to one cluster. Several events
on one date count as one day.

``find_bursts`` answers "did it happen several times in a short stretch?" — what a person
fiddling with cables or settings, or a unit rebooting in a loop, looks like.
"""

from __future__ import annotations

import statistics
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta

DAY_S = 86400.0


@dataclass(frozen=True)
class Recurrence:
    time_of_day_s: float  # centre of the cluster, seconds after local midnight
    spread_s: float  # widest distance of a member from that centre
    dates: tuple[date, ...]  # local dates with a member, ascending
    members: tuple[datetime, ...]  # the first member of each date, ascending
    absent_dates: tuple[date, ...]  # dates it was due but did not happen (host off? gone?)


@dataclass(frozen=True)
class Burst:
    start: datetime
    end: datetime
    count: int


def tod_seconds(moment: datetime) -> float:
    """Seconds since local midnight on the clock ``moment`` carries."""
    return moment.hour * 3600 + moment.minute * 60 + moment.second + moment.microsecond / 1_000_000


def clock_text(seconds: float) -> str:
    """``03:00:09`` for 10809.4 (to the second, wrapping at 24 h)."""
    whole = round(seconds) % int(DAY_S)
    return f"{whole // 3600:02d}:{whole % 3600 // 60:02d}:{whole % 60:02d}"


def find_recurrence(
    times: Sequence[datetime],
    *,
    tolerance_s: float = 90.0,
    min_days: int = 3,
    now: datetime | None = None,
) -> list[Recurrence]:
    """Clusters of ``times`` within +-``tolerance_s`` of one time of day, on >= ``min_days``
    distinct dates. ``now`` (when given) lets a cluster report the dates since its last
    member on which it was already due but did not happen."""
    if len(times) < max(min_days, 1):
        return []
    order = sorted(range(len(times)), key=lambda i: tod_seconds(times[i]))
    values = [tod_seconds(times[i]) for i in order]
    count = len(values)
    # Cut the circle of the day at its widest empty stretch so no cluster straddles the cut.
    gaps = [values[i + 1] - values[i] for i in range(count - 1)] + [values[0] + DAY_S - values[-1]]
    first = (max(range(count), key=lambda i: gaps[i]) + 1) % count
    ring: list[tuple[float, int]] = []
    for step in range(count):
        at = (first + step) % count
        wrapped = values[at] + (DAY_S if first and at < first else 0.0)
        ring.append((wrapped, order[at]))

    clusters: list[list[tuple[float, int]]] = []
    for value, index in ring:
        if clusters and value - clusters[-1][0][0] <= 2 * tolerance_s:
            clusters[-1].append((value, index))
        else:
            clusters.append([(value, index)])

    found = [
        recurrence
        for cluster in clusters
        if (recurrence := _recurrence(cluster, times, tolerance_s, min_days, now)) is not None
    ]
    return sorted(found, key=lambda r: r.time_of_day_s)


def _recurrence(
    cluster: list[tuple[float, int]],
    times: Sequence[datetime],
    tolerance_s: float,
    min_days: int,
    now: datetime | None,
) -> Recurrence | None:
    first_of_day = _first_of_each_day([times[index] for _, index in cluster])
    if len(first_of_day) < min_days:
        return None
    middle = statistics.median(value for value, _ in cluster)
    centre = middle % DAY_S
    dates = tuple(sorted(first_of_day))
    return Recurrence(
        time_of_day_s=centre,
        spread_s=max(abs(value - middle) for value, _ in cluster),
        dates=dates,
        members=tuple(first_of_day[d] for d in dates),
        absent_dates=_absent_dates(dates, centre, tolerance_s, now),
    )


def _first_of_each_day(moments: list[datetime]) -> dict[date, datetime]:
    first: dict[date, datetime] = {}
    for moment in sorted(moments):
        first.setdefault(moment.date(), moment)
    return first


def _days(first: date, last: date) -> Iterator[date]:
    day = first
    while day <= last:
        yield day
        day += timedelta(days=1)


def _absent_dates(
    dates: tuple[date, ...], centre: float, tolerance_s: float, now: datetime | None
) -> tuple[date, ...]:
    """Dates between the first and the last member without one, and (given ``now``) the
    dates after the last member on which the cluster's time of day has already passed."""
    present = set(dates)
    absent = [d for d in _days(dates[0], dates[-1]) if d not in present]
    if now is None:
        return tuple(absent)
    due_today = tod_seconds(now) >= centre + tolerance_s
    after = _days(dates[-1] + timedelta(days=1), now.date())
    return tuple(absent + [d for d in after if d < now.date() or due_today])


def find_bursts(
    times: Sequence[datetime], *, window_s: float = 1800.0, min_events: int = 3
) -> list[Burst]:
    """Runs of >= ``min_events`` moments where each is within ``window_s`` of the previous."""
    runs: list[list[datetime]] = []
    for moment in sorted(times):
        if runs and (moment - runs[-1][-1]).total_seconds() <= window_s:
            runs[-1].append(moment)
        else:
            runs.append([moment])
    return [Burst(run[0], run[-1], len(run)) for run in runs if len(run) >= min_events]
