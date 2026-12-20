"""The watch log: parsing, outages, simultaneous outages with a common cause, recurring times."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from diag_helpers import at

from router_cli.diagnostics import outages
from router_cli.diagnostics.outages import Sample


def probe(
    target: str, start: datetime, oks: str, step: float = 5.0, rtt: float = 1.5
) -> list[Sample]:
    """One sample per character of ``oks``: '+' answered, '-' did not."""
    return [
        Sample(
            start + timedelta(seconds=i * step),
            target,
            c == "+",
            rtt if c == "+" else None,
            None if c == "+" else "timeout",
        )
        for i, c in enumerate(oks)
    ]


# ── the log format ───────────────────────────────────────────────────────────
def test_a_sample_survives_a_round_trip_through_the_log() -> None:
    sample = Sample(at(17, 3, 0, 9.25), "gateway:192.0.2.1", False, None, "timeout")
    (back,), skipped = outages.parse_log(outages.encode(sample) + "\n")
    assert back == sample
    assert skipped == 0
    assert json.loads(outages.encode(sample))["rtt"] is None


def test_a_torn_or_foreign_line_is_skipped_and_counted_not_fatal() -> None:
    good = outages.encode(Sample(at(17, 3, 0), "gateway:192.0.2.1", True, 1.0))
    torn = good[:-9]  # what a killed process leaves behind
    text = "\n".join(
        [
            good,
            torn,
            "",
            "not json",
            '["a list"]',
            '{"ts": "yesterday", "target": "x", "ok": true}',
            '{"ts": "2026-12-17T03:00:00+01:00", "target": "x", "ok": "yes"}',
            good,
        ]
    )
    samples, skipped = outages.parse_log(text)
    assert len(samples) == 2
    assert skipped == 5  # the blank line is not a casualty


def test_a_timestamp_without_an_offset_is_taken_as_local_time() -> None:
    text = '{"ts":"2026-12-17T03:00:00","target":"x:1","ok":true,"rtt":1}'
    (sample,), _ = outages.parse_log(text)
    assert sample.ts.tzinfo is not None


# ── outages ──────────────────────────────────────────────────────────────────
def test_one_lost_probe_is_a_blip_two_in_a_row_are_an_outage() -> None:
    blip = probe("gateway:192.0.2.1", at(17, 3, 0), "++-++++")
    real = probe("gateway:192.0.2.1", at(17, 3, 0), "++--+++")
    assert outages.find_outages(blip) == []
    (outage,) = outages.find_outages(real)
    assert outage.failures == 2
    assert outage.recovered
    assert outage.start == at(17, 3, 0, 10)
    assert outage.end == at(17, 3, 0, 20)  # the first answer after the failures
    assert outage.duration_s == 10.0


def test_a_carrier_loss_counts_at_once_because_the_kernel_does_not_flake() -> None:
    (outage,) = outages.find_outages(probe("carrier:eth0", at(17, 3, 0), "++-++"))
    assert outage.failures == 1


def test_an_outage_still_running_when_the_log_ends_is_not_recovered() -> None:
    (outage,) = outages.find_outages(probe("internet:192.0.2.9", at(17, 3, 0), "++---"))
    assert not outage.recovered
    assert outage.end == at(17, 3, 0, 20)  # the last failed probe: nothing later is known


def test_a_hole_in_the_log_is_not_an_outage_and_ends_a_run_that_was_open() -> None:
    first = probe("gateway:192.0.2.1", at(17, 3, 0), "++--")
    second = probe("gateway:192.0.2.1", at(17, 4, 0), "--++")  # a different run, an hour later
    found = outages.find_outages(first + second)
    assert [(o.start, o.recovered) for o in found] == [
        (at(17, 3, 0, 10), False),  # cut off by the hole, not carried across it
        (at(17, 4, 0), True),
    ]


# ── incidents ────────────────────────────────────────────────────────────────
def test_targets_that_fail_together_are_one_incident_with_the_shallowest_layer_as_cause() -> None:
    t = at(17, 3, 0)
    samples = (
        probe("gateway:192.0.2.1", t, "++----++")
        + probe("internet:192.0.2.9", t, "++----++")
        + probe("dns:192.0.2.1", t, "++---+++")
        + probe("node:192.0.2.20", t, "++++++++")
    )
    (incident,) = outages.group_incidents(outages.find_outages(samples))
    assert incident.simultaneous
    assert incident.targets == ("dns:192.0.2.1", "gateway:192.0.2.1", "internet:192.0.2.9")
    assert incident.common == "gateway"
    assert "stopped answering while this host's cable stayed up" in incident.cause


def test_a_carrier_loss_in_the_same_stretch_names_the_cable_not_the_gateway() -> None:
    t = at(17, 3, 0)
    samples = probe("carrier:eth0", t, "++-++++") + probe("gateway:192.0.2.1", t, "++--+++")
    (incident,) = outages.group_incidents(outages.find_outages(samples))
    assert incident.common == "carrier"


def test_internet_and_dns_down_with_a_live_gateway_blames_the_line() -> None:
    t = at(17, 3, 0)
    samples = probe("internet:192.0.2.9", t, "+---++") + probe("dns:192.0.2.1", t, "+---++")
    (incident,) = outages.group_incidents(outages.find_outages(samples))
    assert incident.common == "internet"


def test_outages_far_apart_are_separate_incidents() -> None:
    samples = probe("gateway:192.0.2.1", at(17, 3, 0), "++--++++++++--++")
    found = outages.group_incidents(outages.find_outages(samples))
    assert len(found) == 2
    assert not any(i.simultaneous for i in found)


# ── the summary ──────────────────────────────────────────────────────────────
def test_statistics_per_target_ignore_failed_probes_in_the_latency() -> None:
    samples = probe("gateway:192.0.2.1", at(17, 3, 0), "++-+", rtt=2.0)
    (stats,) = outages.target_stats(samples, [])
    assert (stats.samples, stats.answered) == (4, 3)
    assert stats.loss_pct == 25.0
    assert (stats.min_ms, stats.avg_ms, stats.max_ms, stats.p95_ms) == (2.0, 2.0, 2.0, 2.0)


def test_a_time_of_day_pattern_comes_from_the_history_not_just_the_run() -> None:
    history: list[Sample] = []
    for day in (10, 11, 12, 15):
        history += probe("gateway:192.0.2.1", at(day, 2, 59, 50), "+++--+++", step=5.0)
    run = probe("gateway:192.0.2.1", at(17, 14, 0), "++++")
    summary = outages.summarize(run, history + run, at(17, 14, 1))
    assert summary.outages == []
    assert len(summary.recurrences) == 1
    assert summary.recurrences[0].dates and len(summary.recurrences[0].dates) == 4
    assert outages.patterns.clock_text(summary.recurrences[0].time_of_day_s).startswith("03:00:")


def test_a_short_log_says_why_it_cannot_show_a_pattern() -> None:
    run = probe("gateway:192.0.2.1", at(17, 3, 0), "++--++")
    summary = outages.summarize(run, run, at(17, 3, 1), skipped=2)
    assert summary.recurrences == []
    assert any("at least 3 days" in n for n in summary.notes)
    assert any("2 unreadable" in n for n in summary.notes)


def test_the_json_summary_keeps_its_keys() -> None:
    run = probe("gateway:192.0.2.1", at(17, 3, 0), "++--++") + probe(
        "internet:192.0.2.9", at(17, 3, 0), "++--++"
    )
    data = outages.to_dict(outages.summarize(run, run, at(17, 3, 1)), "/tmp/w.jsonl")
    assert list(data) == [
        "schema",
        "log",
        "from",
        "to",
        "samples",
        "skipped_lines",
        "targets",
        "outages",
        "incidents",
        "patterns",
        "history",
        "notes",
    ]
    assert data["schema"] == 1
    target = data["targets"][0]  # type: ignore[index]
    assert list(target) == ["target", "samples", "answered", "loss_pct", "rtt_ms", "outages"]
    assert list(target["rtt_ms"]) == ["min", "avg", "max", "p95"]
    incident = data["incidents"][0]  # type: ignore[index]
    assert list(incident) == [
        "start",
        "end",
        "duration_s",
        "targets",
        "simultaneous",
        "common",
        "cause",
        "confidence",
    ]
    assert incident["common"] == "gateway" and incident["confidence"] == "INFERRED"
    json.dumps(data)  # serialisable as is


def test_the_text_summary_names_the_incident_and_its_cause() -> None:
    run = probe("gateway:192.0.2.1", at(17, 3, 0), "++--++") + probe(
        "internet:192.0.2.9", at(17, 3, 0), "++--++"
    )
    text = outages.render(outages.summarize(run, run, at(17, 3, 1)), None)
    assert "gateway:192.0.2.1, internet:192.0.2.9" in text
    assert "together: likely the gateway stopped answering" in text
    assert "[INFERRED]" in text


def test_a_quiet_run_says_so() -> None:
    run = probe("gateway:192.0.2.1", at(17, 3, 0), "++++")
    assert "no outage in this run" in outages.render(
        outages.summarize(run, run, at(17, 3, 1)), None
    )
    assert outages.render(outages.summarize([], [], at(17, 3, 1)), None).startswith("no probes")


def test_a_carrier_has_no_latency_and_the_summary_does_not_pretend_it_did() -> None:
    carrier = [Sample(at(17, 3, 0, 5 * i), "carrier:eth0", True) for i in range(3)]  # no rtt
    run = carrier + probe("gateway:192.0.2.1", at(17, 3, 0), "---")
    text = outages.render(outages.summarize(run, run, at(17, 3, 1)), None)
    carrier = next(
        line for line in text.splitlines() if "carrier:eth0" in line and "answered" in line
    )
    gateway = next(
        line for line in text.splitlines() if "gateway:192.0.2.1" in line and "answered" in line
    )
    assert "link state" in carrier and "no answer" not in carrier
    assert "no answer" in gateway
