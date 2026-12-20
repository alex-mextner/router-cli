"""link — carrier-loss episodes, whose doing they were, and what they look like.

The kernel logs every carrier change of a NIC. Turned into a list of *episodes* (a device
that reboots drops the link, restores it, drops it again and restores it for good: that is ONE
episode with two bounces), the journal answers:

- WHOSE DOING: when the carrier drops with nothing local before it, and the network manager
  only reacts afterwards (NetworkManager waits a few seconds before it believes a carrier
  loss), the link partner dropped it; the host followed. A deactivation, an administrator's
  ``ip link set``, a suspend or a driver reset in the half minute before points the other way.
- WHEN: the same time every night is a schedule on the other end; several episodes within
  half an hour is somebody working on cables or settings (see :mod:`.patterns`).
- WHAT: the sequence of ups and downs and its timing — the same shape every night is the
  fingerprint of one particular device rebooting.

Episodes that span a boot or a suspend are dropped: the NIC went down because the host did.
"""

from __future__ import annotations

import itertools
import statistics
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from .journal import LinkEvent, Marker, Reaction, Trigger

MERGE_GAP_S = 60.0  # a drop within this of the last restore belongs to the same episode
LEAD_S = 30.0  # a local trigger this long before the kernel's report is the likely cause
FOLLOW_S = 30.0  # the manager's reaction this long after the kernel's report belongs to it


@dataclass(frozen=True)
class Episode:
    """First carrier loss to the last restore before the link stayed up for a minute."""

    start: datetime
    end: datetime | None  # None: no restore was logged
    events: tuple[LinkEvent, ...]

    @property
    def bounces(self) -> int:
        return sum(1 for e in self.events if not e.up)

    @property
    def duration_s(self) -> float | None:
        return None if self.end is None else (self.end - self.start).total_seconds()


Pair = tuple[LinkEvent, LinkEvent | None]  # a carrier loss and the restore that ended it


def _loss_and_restore(events: Sequence[LinkEvent]) -> list[Pair]:
    pairs: list[Pair] = []
    down: LinkEvent | None = None
    for event in sorted(events, key=lambda e: e.at):
        if not event.up and down is None:
            down = event  # a second "down" in a row is the same loss logged twice
        elif event.up and down is not None:
            pairs.append((down, event))
            down = None
        # an "up" with no "down" before it is the link coming up at boot
    if down is not None:
        pairs.append((down, None))
    return pairs


def _continues(previous: Pair, pair: Pair, merge_gap_s: float) -> bool:
    restored = previous[1]
    return restored is not None and (pair[0].at - restored.at).total_seconds() <= merge_gap_s


def _episode(group: list[Pair]) -> Episode:
    last_restore = group[-1][1]
    return Episode(
        start=group[0][0].at,
        end=last_restore.at if last_restore is not None else None,
        events=tuple(e for pair in group for e in pair if e is not None),
    )


def build_episodes(
    events: Sequence[LinkEvent],
    markers: Sequence[Marker] = (),
    *,
    merge_gap_s: float = MERGE_GAP_S,
) -> list[Episode]:
    """Carrier-loss episodes from the kernel's link events, oldest first. A drop right after
    a boot or the start of a suspend, or one whose restore came after one, is the host's own
    doing and is left out."""
    stops = [m.at for m in markers if m.kind in ("boot", "suspend")]
    pairs = [p for p in _loss_and_restore(events) if not _spans_a_stop(p, stops)]
    groups: list[list[Pair]] = []
    for pair in pairs:
        if groups and _continues(groups[-1][-1], pair, merge_gap_s):
            groups[-1].append(pair)
        else:
            groups.append([pair])
    return [_episode(group) for group in groups]


def _spans_a_stop(pair: tuple[LinkEvent, LinkEvent | None], stops: Sequence[datetime]) -> bool:
    down, up = pair
    return any(
        down.at.timestamp() - LEAD_S <= stop.timestamp()
        and (up is None or stop.timestamp() <= up.at.timestamp())
        for stop in stops
    )


@dataclass(frozen=True)
class Cause:
    verdict: Literal["peer", "local"]
    confirmed: bool  # the journal shows it (vs. nothing local was logged, so presumably the peer)
    triggers: tuple[Trigger, ...] = ()
    reaction: Reaction | None = None
    lag_s: float | None = None  # the manager's reaction, this long after the kernel's report


def classify(
    episode: Episode,
    reactions: Sequence[Reaction],
    triggers: Sequence[Trigger],
    *,
    lead_s: float = LEAD_S,
    follow_s: float = FOLLOW_S,
) -> Cause:
    """Whose doing the episode's first carrier loss was."""
    moment = episode.start
    local = tuple(t for t in triggers if -1.0 <= (moment - t.at).total_seconds() <= lead_s)
    if local:
        return Cause("local", True, triggers=local)
    following = [
        r for r in reactions if not r.up and -1.0 <= (r.at - moment).total_seconds() <= follow_s
    ]
    if following:
        first = min(following, key=lambda r: r.at)
        return Cause(
            "peer", True, reaction=first, lag_s=max(0.0, (first.at - moment).total_seconds())
        )
    return Cause("peer", False)


@dataclass(frozen=True)
class CauseSummary:
    peer_confirmed: int
    peer_inferred: int
    local: int
    median_lag_s: float | None

    @property
    def total(self) -> int:
        return self.peer_confirmed + self.peer_inferred + self.local


def summarize_causes(causes: Sequence[Cause]) -> CauseSummary:
    tally = Counter((c.verdict, c.confirmed) for c in causes)
    lags = [c.lag_s for c in causes if c.lag_s is not None]
    return CauseSummary(
        peer_confirmed=tally[("peer", True)],
        peer_inferred=tally[("peer", False)],
        local=tally[("local", True)] + tally[("local", False)],
        median_lag_s=statistics.median(lags) if lags else None,
    )


@dataclass(frozen=True)
class Step:
    """One gap of the typical sequence: the next event ("up" or "down") and how long it took."""

    event: Literal["up", "down"]
    median_s: float
    min_s: float
    max_s: float


@dataclass(frozen=True)
class Shape:
    """What the typical episode looks like, from those with the most common event count."""

    episodes: int  # how many episodes share the typical shape
    steps: tuple[Step, ...]
    total_median_s: float | None
    total_min_s: float | None
    total_max_s: float | None


def _modal_group(episodes: Sequence[Episode]) -> tuple[list[Episode], int] | None:
    """The episodes with the most common event count (the longest of equally common ones), and
    how many there are; None when fewer than two share a sequence of at least one gap."""
    counts = Counter(len(e.events) for e in episodes)
    if not counts:
        return None
    events, members = max(counts.items(), key=lambda item: (item[1], item[0]))
    if members < 2 or events < 2:
        return None
    return [e for e in episodes if len(e.events) == events], members


def _step(group: Sequence[Episode], k: int) -> Step:
    gaps = [(e.events[k].at - e.events[k - 1].at).total_seconds() for e in group]
    return Step(
        event="up" if group[0].events[k].up else "down",
        median_s=statistics.median(gaps),
        min_s=min(gaps),
        max_s=max(gaps),
    )


def episode_shape(episodes: Sequence[Episode]) -> Shape | None:
    """The typical sequence of the episodes that share the most common shape."""
    modal = _modal_group(episodes)
    if modal is None:
        return None
    group, members = modal
    totals = [e.duration_s for e in group if e.duration_s is not None]
    return Shape(
        episodes=members,
        steps=tuple(_step(group, k) for k in range(1, len(group[0].events))),
        total_median_s=statistics.median(totals) if totals else None,
        total_min_s=min(totals) if totals else None,
        total_max_s=max(totals) if totals else None,
    )


@dataclass(frozen=True)
class ParameterChange:
    """The link came back with a different speed or flow control than the one before."""

    at: datetime
    before: LinkEvent
    after: LinkEvent
    kind: Literal["speed-drop", "speed-rise", "flow-control", "duplex"]


def _changed(before: str | None, after: str | None) -> bool:
    return before is not None and after is not None and before != after


def _change_kind(
    before: LinkEvent, after: LinkEvent
) -> Literal["speed-drop", "speed-rise", "flow-control", "duplex"] | None:
    if before.speed_mbps and after.speed_mbps and before.speed_mbps != after.speed_mbps:
        return "speed-drop" if after.speed_mbps < before.speed_mbps else "speed-rise"
    if _changed(before.duplex, after.duplex):
        return "duplex"
    if _changed(before.flow_control, after.flow_control):
        return "flow-control"
    return None


def parameter_changes(events: Sequence[LinkEvent]) -> list[ParameterChange]:
    ups = [e for e in sorted(events, key=lambda e: e.at) if e.up]
    pairs = [
        (before, after, _change_kind(before, after)) for before, after in itertools.pairwise(ups)
    ]
    return [ParameterChange(after.at, before, after, kind) for before, after, kind in pairs if kind]
