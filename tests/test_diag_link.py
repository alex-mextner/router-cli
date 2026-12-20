"""Carrier-loss episodes, local-vs-peer cause, typical shape, parameter changes."""

from __future__ import annotations

from datetime import date, timedelta

from diag_helpers import (
    IFACE,
    at,
    kernel_link,
    night_lines,
    nights,
    nm_carrier_lost,
    nm_line,
    stamp,
)

from router_cli.diagnostics import journal, link
from router_cli.diagnostics.journal import JournalFacts, parse_line


def facts_from(*raw: str) -> JournalFacts:
    parsed = [p for p in (parse_line(r) for r in raw) if p is not None]
    return journal.analyse(parsed, IFACE)


def sample_night(day: int = 16, **kwargs: object) -> JournalFacts:
    return facts_from(*night_lines(date(2026, 12, day), **kwargs))  # type: ignore[arg-type]


# ── episodes ─────────────────────────────────────────────────────────────────
def test_the_nightly_double_bounce_is_one_episode() -> None:
    facts = sample_night()
    (episode,) = link.build_episodes(facts.links)
    assert episode.bounces == 2 and len(episode.events) == 4
    assert episode.start == at(16, 3, 0, 9)
    assert episode.end == at(16, 3, 0, 9) + timedelta(seconds=17.9 + 14.4 + 27.0)
    assert episode.duration_s is not None and abs(episode.duration_s - 59.3) < 0.01


def test_episodes_split_after_a_quiet_minute_and_merge_before() -> None:
    def events(gap: float) -> list[journal.LinkEvent]:
        return facts_from(
            kernel_link(at(16, 18, 0, 0), False),
            kernel_link(at(16, 18, 0, 10), True),
            kernel_link(at(16, 18, 0, 10) + timedelta(seconds=gap), False),
            kernel_link(at(16, 18, 0, 30) + timedelta(seconds=gap), True),
        ).links

    assert len(link.build_episodes(events(60.0))) == 1
    assert len(link.build_episodes(events(61.0))) == 2
    assert len(link.build_episodes(events(5.0), merge_gap_s=1.0)) == 2


def test_duplicate_down_and_orphan_up_are_ignored() -> None:
    facts = facts_from(
        kernel_link(at(16, 1, 0, 0), True),  # up at boot, nothing came before
        kernel_link(at(16, 2, 0, 0), False),
        kernel_link(at(16, 2, 0, 1), False),  # logged twice
        kernel_link(at(16, 2, 0, 9), True),
    )
    (episode,) = link.build_episodes(facts.links)
    assert episode.start == at(16, 2, 0, 0) and episode.end == at(16, 2, 0, 9)
    assert episode.bounces == 1


def test_a_down_without_a_restore_is_an_open_episode() -> None:
    facts = facts_from(kernel_link(at(16, 2, 0, 0), False))
    (episode,) = link.build_episodes(facts.links)
    assert episode.end is None and episode.duration_s is None


def test_a_down_up_pair_spanning_a_boot_or_suspend_is_not_a_flap() -> None:
    def marker(kind: str, day: int, hh: int, mm: int, ss: int) -> str:
        message = {
            "boot": "Linux version 6.8.0 (buildd) #1 SMP",
            "suspend": "PM: suspend entry (deep)",
        }[kind]
        return f"{stamp(at(day, hh, mm, ss))} testhost kernel: {message}"

    shutdown = facts_from(
        kernel_link(at(16, 22, 0, 0), False),  # the box powers off
        marker("boot", 17, 7, 0, 0),
        kernel_link(at(17, 7, 0, 5), True),
    )
    assert link.build_episodes(shutdown.links, shutdown.markers) == []
    asleep = facts_from(
        marker("suspend", 16, 22, 0, 0),  # the NIC goes down just after the suspend begins
        kernel_link(at(16, 22, 0, 1), False),
        kernel_link(at(16, 23, 59, 0), True),
    )
    assert link.build_episodes(asleep.links, asleep.markers) == []
    booting = facts_from(
        marker("boot", 16, 7, 0, 0),  # the PHY settles a few seconds after the boot line
        kernel_link(at(16, 7, 0, 3), False),
        kernel_link(at(16, 7, 0, 8), True),
    )
    assert link.build_episodes(booting.links, booting.markers) == []
    # a marker elsewhere does not hide a real flap
    real = facts_from(
        marker("boot", 16, 1, 0, 0),
        kernel_link(at(16, 3, 0, 9), False),
        kernel_link(at(16, 3, 0, 26), True),
    )
    assert len(link.build_episodes(real.links, real.markers)) == 1


# ── whose doing ──────────────────────────────────────────────────────────────
def test_the_manager_following_the_kernel_means_the_peer_dropped_the_link() -> None:
    facts = sample_night(nm_delay=6.0)
    (episode,) = link.build_episodes(facts.links)
    cause = link.classify(episode, facts.reactions, facts.triggers)
    assert (cause.verdict, cause.confirmed) == ("peer", True)
    assert cause.lag_s is not None and abs(cause.lag_s - 6.0) < 0.01
    assert cause.reaction is not None and cause.reaction.by == "NetworkManager"


def test_nothing_local_and_no_reaction_is_an_inferred_peer() -> None:
    facts = sample_night(nm_follows=False)
    (episode,) = link.build_episodes(facts.links)
    cause = link.classify(episode, facts.reactions, facts.triggers)
    assert (cause.verdict, cause.confirmed, cause.lag_s) == ("peer", False, None)


def test_a_local_trigger_just_before_means_this_host_did_it() -> None:
    sudo = (
        f"{stamp(at(16, 3, 0, 5))} testhost sudo[99]: tester : TTY=pts/1 ; USER=root ; "
        "COMMAND=/usr/sbin/ip link set eth0 down"
    )
    facts = facts_from(
        sudo,
        kernel_link(at(16, 3, 0, 9), False),
        nm_carrier_lost(at(16, 3, 0, 15)),
        kernel_link(at(16, 3, 0, 26), True),
    )
    (episode,) = link.build_episodes(facts.links)
    cause = link.classify(episode, facts.reactions, facts.triggers)
    assert (cause.verdict, cause.confirmed) == ("local", True)
    assert [t.kind for t in cause.triggers] == ["admin-command"]


def test_a_trigger_long_before_does_not_count() -> None:
    old = nm_line(
        at(16, 2, 50, 0),
        "device (eth0): state change: activated -> deactivating (reason 'user-requested')",
    )
    facts = facts_from(
        old,
        kernel_link(at(16, 3, 0, 9), False),
        nm_carrier_lost(at(16, 3, 0, 15)),
        kernel_link(at(16, 3, 0, 26), True),
    )
    (episode,) = link.build_episodes(facts.links)
    assert link.classify(episode, facts.reactions, facts.triggers).verdict == "peer"


def test_a_reaction_to_an_earlier_episode_is_not_taken_for_this_one() -> None:
    facts = facts_from(
        nm_carrier_lost(at(16, 2, 59, 0)),
        kernel_link(at(16, 3, 0, 9), False),
        kernel_link(at(16, 3, 0, 26), True),
    )
    (episode,) = link.build_episodes(facts.links)
    cause = link.classify(episode, facts.reactions, facts.triggers)
    assert (cause.verdict, cause.confirmed) == ("peer", False)


def test_cause_summary_counts_and_median_lag() -> None:
    nightly = nights([1, 2, 3])
    facts = facts_from(*nightly)
    episodes = link.build_episodes(facts.links)
    causes = [link.classify(e, facts.reactions, facts.triggers) for e in episodes]
    summary = link.summarize_causes(causes)
    assert (summary.peer_confirmed, summary.peer_inferred, summary.local) == (3, 0, 0)
    assert summary.total == 3
    assert summary.median_lag_s is not None and abs(summary.median_lag_s - 6.0) < 0.01
    assert link.summarize_causes([]).median_lag_s is None


# ── shape ────────────────────────────────────────────────────────────────────
def test_the_typical_shape_of_the_nightly_double_bounce() -> None:
    facts = facts_from(*nights(list(range(1, 21))))
    episodes = link.build_episodes(facts.links)
    assert len(episodes) == 20
    shape = link.episode_shape(episodes)
    assert shape is not None and shape.episodes == 20
    assert [s.event for s in shape.steps] == ["up", "down", "up"]
    up1, down, up2 = shape.steps
    assert 17.0 <= up1.min_s <= up1.median_s <= up1.max_s <= 18.8
    assert 14.0 <= down.min_s <= down.max_s <= 15.0
    assert up2.min_s >= 21.0 and up2.max_s <= 34.0
    assert shape.total_median_s is not None and 50 < shape.total_median_s < 70


def test_shape_uses_the_most_common_event_count_and_needs_two() -> None:
    facts = facts_from(
        *night_lines(date(2026, 12, 1)),
        *night_lines(date(2026, 12, 2)),
        kernel_link(at(3, 3, 0, 9), False),  # a one-off single bounce
        kernel_link(at(3, 3, 0, 20), True),
    )
    episodes = link.build_episodes(facts.links)
    shape = link.episode_shape(episodes)
    assert shape is not None and shape.episodes == 2 and len(shape.steps) == 3
    assert link.episode_shape(episodes[:1]) is None
    assert link.episode_shape([]) is None


# ── what changed when the link came back ─────────────────────────────────────
def test_speed_and_flow_control_changes_between_link_ups() -> None:
    facts = facts_from(
        kernel_link(at(14, 17, 53, 21), True, flow="off", speed="1Gbps/Full"),
        kernel_link(at(14, 18, 0, 0), False),
        kernel_link(at(14, 18, 0, 4), True, flow="rx/tx", speed="1Gbps/Full"),
        kernel_link(at(15, 1, 0, 0), False),
        kernel_link(at(15, 1, 0, 3), True, flow="rx/tx", speed="100Mbps/Full"),
        kernel_link(at(16, 1, 0, 0), False),
        kernel_link(at(16, 1, 0, 3), True, flow="rx/tx", speed="1Gbps/Full"),
    )
    kinds = [(c.kind, c.at.day) for c in link.parameter_changes(facts.links)]
    assert kinds == [("flow-control", 14), ("speed-drop", 15), ("speed-rise", 16)]


def test_no_change_no_report() -> None:
    facts = facts_from(*nights([1, 2]))
    assert link.parameter_changes(facts.links) == []
