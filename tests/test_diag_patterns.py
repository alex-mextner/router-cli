"""Recurrence (the nightly 03:00 signature) and bursts in lists of timestamps."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone

from diag_helpers import TZ, at

from router_cli.diagnostics import patterns
from router_cli.diagnostics.findings import Evidence, Finding, Report, rank


def test_clock_text_wraps_and_rounds() -> None:
    assert patterns.clock_text(10809.4) == "03:00:09"
    assert patterns.clock_text(86399.7) == "00:00:00"
    assert patterns.clock_text(0) == "00:00:00"


def test_tod_uses_the_clock_the_timestamp_carries() -> None:
    utc = datetime(2026, 12, 16, 2, 0, 9, tzinfo=UTC)
    assert patterns.tod_seconds(utc) == 2 * 3600 + 9
    assert patterns.tod_seconds(utc.astimezone(TZ)) == 3 * 3600 + 9


def test_nightly_pattern_found_across_days_with_jitter() -> None:
    nights = [at(d, 3, 0, 8 + d % 3) for d in range(1, 21)]  # 03:00:08..10 for 20 nights
    noise = [at(5, 14, 33, 15), at(12, 12, 59, 54), at(16, 18, 11, 13)]
    (found,) = patterns.find_recurrence([*nights, *noise])
    assert len(found.dates) == 20
    assert patterns.clock_text(found.time_of_day_s) == "03:00:09"
    assert found.spread_s <= 1.5
    assert found.dates[0] == date(2026, 12, 1) and found.dates[-1] == date(2026, 12, 20)
    assert found.absent_dates == ()


def test_less_than_min_days_is_not_a_pattern() -> None:
    assert patterns.find_recurrence([at(1, 3, 0, 9), at(2, 3, 0, 9)]) == []
    assert patterns.find_recurrence([at(1, 3, 0, 9), at(2, 3, 0, 9)], min_days=2) != []


def test_several_events_on_one_date_count_as_one_day() -> None:
    bursty = [at(1, 3, 0, 9), at(1, 3, 0, 40), at(1, 3, 1, 3), at(2, 3, 0, 9), at(2, 3, 0, 41)]
    assert patterns.find_recurrence(bursty, tolerance_s=120) == []  # two days only
    three = [*bursty, at(3, 3, 0, 9)]
    (found,) = patterns.find_recurrence(three, tolerance_s=120)
    assert len(found.dates) == 3
    assert [m.day for m in found.members] == [1, 2, 3]
    assert found.members[0] == at(1, 3, 0, 9)  # the first member of each date


def test_uniformly_spread_events_are_not_a_pattern() -> None:
    spread = [at(d, (d * 5) % 24, (d * 7) % 60) for d in range(1, 15)]
    assert patterns.find_recurrence(spread) == []


def test_cluster_across_midnight_is_one_cluster() -> None:
    times = [at(1, 23, 59, 58), at(3, 0, 0, 3), at(3, 23, 59, 55), at(5, 0, 0, 1)]
    (found,) = patterns.find_recurrence(times, tolerance_s=30, min_days=3)
    assert len(found.dates) >= 3
    assert abs(((found.time_of_day_s + 43200) % 86400) - 43200) < 10  # within 10 s of midnight


def test_two_patterns_are_reported_separately() -> None:
    times = [at(d, 3, 0, 9) for d in range(1, 6)] + [at(d, 16, 30, 0) for d in range(1, 6)]
    found = patterns.find_recurrence(times)
    assert [patterns.clock_text(f.time_of_day_s) for f in found] == ["03:00:09", "16:30:00"]


def test_absent_dates_inside_the_span_and_since_the_last_member() -> None:
    nights = [at(d, 3, 0, 9) for d in (1, 2, 3, 4, 6, 7, 10)]  # missed the 5th, 8th and 9th
    now = at(12, 21, 0)
    (found,) = patterns.find_recurrence(nights, now=now)
    assert found.absent_dates == (
        date(2026, 12, 5),
        date(2026, 12, 8),
        date(2026, 12, 9),
        date(2026, 12, 11),
        date(2026, 12, 12),  # today's 03:00 has passed too
    )


def test_today_is_not_absent_before_its_time_of_day() -> None:
    nights = [at(d, 3, 0, 9) for d in (1, 2, 3)]
    (found,) = patterns.find_recurrence(nights, now=at(4, 1, 0))
    assert found.absent_dates == ()
    (found,) = patterns.find_recurrence(nights, now=at(4, 3, 30))
    assert found.absent_dates == (date(2026, 12, 4),)


def test_daylight_saving_change_keeps_the_local_time() -> None:
    winter = timezone(timedelta(hours=1))
    summer = timezone(timedelta(hours=2))
    times = [
        datetime(2026, 3, 27, 3, 0, 9, tzinfo=winter),
        datetime(2026, 3, 28, 3, 0, 9, tzinfo=winter),
        datetime(2026, 3, 30, 3, 0, 9, tzinfo=summer),  # the clock moved on the 29th
        datetime(2026, 3, 31, 3, 0, 9, tzinfo=summer),
    ]
    (found,) = patterns.find_recurrence(times)
    assert len(found.dates) == 4 and found.spread_s < 1


def test_bursts_group_nearby_events() -> None:
    times = [
        at(16, 18, 11, 13),
        at(16, 18, 25, 4),
        at(16, 18, 31, 51),
        at(16, 18, 39, 16),
        at(17, 0, 54, 14),
        at(17, 3, 0, 9),
    ]
    (burst,) = patterns.find_bursts(times)
    assert burst.count == 4
    assert burst.start == at(16, 18, 11, 13) and burst.end == at(16, 18, 39, 16)
    assert patterns.find_bursts(times, min_events=5) == []
    assert patterns.find_bursts([]) == []


def test_findings_rank_by_severity_confidence_recency_then_id() -> None:
    def finding(id_: str, severity: str, confidence: str, at_: str | None = None) -> Finding:
        evidence = (Evidence(text="x", at=at_),) if at_ else ()
        return Finding(
            id=id_,
            severity=severity,  # type: ignore[arg-type]
            title=id_,
            evidence=evidence,
            confidence=confidence,  # type: ignore[arg-type]
            next_check="-",
        )

    ranked = rank(
        [
            finding("z-info", "info", "CONFIRMED"),
            finding("b-warn-inferred", "warning", "INFERRED"),
            finding("a-warn-old", "warning", "CONFIRMED", "2026-12-01T00:00:00+01:00"),
            finding("c-warn-new", "warning", "CONFIRMED", "2026-12-16T00:00:00+01:00"),
            finding("d-crit", "critical", "INFERRED"),
        ]
    )
    assert [f.id for f in ranked] == [
        "d-crit",
        "c-warn-new",
        "a-warn-old",
        "b-warn-inferred",
        "z-info",
    ]


def test_report_json_keys_are_the_documented_ones() -> None:
    report = Report(
        generated_at=at(17, 21, 0),
        since="3d",
        active=False,
        network={"interface": "eth0"},
        checks=[],
        findings=[],
    )
    data = report.to_dict()
    assert list(data) == [
        "schema",
        "generated_at",
        "since",
        "active",
        "network",
        "summary",
        "checks",
        "findings",
    ]
    assert list(data["network"]) == ["interface", "address", "subnet", "gateway", "gateway_mac"]
    assert data["summary"] == {"critical": 0, "warning": 0, "info": 0}
