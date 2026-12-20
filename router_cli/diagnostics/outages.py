"""outages — turn a ``router watch`` log into outages, simultaneous outages and recurring times.

The log is JSON lines, one probe per line (``encode`` writes, ``parse_log`` reads)::

    {"ts":"2026-12-17T03:00:11.204+03:00","target":"gateway:192.168.0.1","ok":false,"rtt":null,"err":"timeout"}

``target`` is ``<kind>:<address or interface>``; the kinds are ``carrier``, ``gateway``,
``internet``, ``resolver``, ``dns``, ``dhcp-server``, ``node`` and ``target``. ``rtt`` is
milliseconds. A log is appended to by every run, so it spans days; ``parse_log`` skips what it
cannot read and says how many lines that was.

An *outage* of a target is a run of failed probes (two in a row; one for ``carrier``, which
is read from the kernel and does not flake) that ended with an answer or with the end of the
log. Samples further apart than ``GAP_S`` belong to different runs: no outage spans them.
An *incident* is the outages of several targets that overlap in time; the shallowest layer
that failed (the cable, then the gateway, then the line) is named as the common cause.
Everything here is pure: the sampling loop is in ``commands/watch.py``.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from ..durations import human_duration
from . import patterns
from .facts import clock, day_clock

SCHEMA_VERSION = 1
MIN_FAILURES = 2  # failed probes in a row that make an outage
GAP_S = 120.0  # further apart than this, two samples come from different runs
SLACK_S = 10.0  # outages starting this close after another ended are one incident
LAYERS = ("carrier", "gateway", "dhcp-server", "internet", "resolver", "dns", "node", "target")

CAUSES = {
    "carrier": "the link of this host's own NIC dropped and everything behind it went dark "
    "with it: the cable, the port, or the device at the other end of the cable",
    "gateway": "the gateway stopped answering while this host's cable stayed up: it hung or "
    "rebooted, and everything behind it vanished with it",
    "dhcp-server": "the DHCP server stopped answering",
    "internet": "the LAN and the gateway answered but the internet did not: the line or the "
    "provider",
    "resolver": "a LAN resolver stopped answering",
    "dns": "only DNS queries failed: the resolver, not the network",
    "node": "a mesh node went quiet: its power, its backhaul or the node itself",
    "target": "one watched address stopped answering",
}


@dataclass(frozen=True)
class Sample:
    ts: datetime
    target: str
    ok: bool
    rtt_ms: float | None = None
    err: str | None = None


def kind(target: str) -> str:
    return target.partition(":")[0]


def encode(sample: Sample) -> str:
    record: dict[str, object] = {
        "ts": sample.ts.isoformat(timespec="milliseconds"),
        "target": sample.target,
        "ok": sample.ok,
        "rtt": None if sample.rtt_ms is None else round(sample.rtt_ms, 2),
    }
    if sample.err:
        record["err"] = sample.err
    return json.dumps(record, separators=(",", ":"))


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _sample(raw: object) -> Sample | None:
    if not isinstance(raw, dict):
        return None
    stamp, target, ok = raw.get("ts"), raw.get("target"), raw.get("ok")
    if not isinstance(stamp, str) or not isinstance(target, str) or not isinstance(ok, bool):
        return None
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    err = raw.get("err")
    return Sample(
        moment if moment.tzinfo else moment.astimezone(),
        target,
        ok,
        _number(raw.get("rtt")),
        err if isinstance(err, str) else None,
    )


def parse_log(text: str) -> tuple[list[Sample], int]:
    """(samples, lines skipped): blank lines are not counted, junk and torn lines are."""
    samples: list[Sample] = []
    skipped = 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            found = _sample(json.loads(line))
        except ValueError:
            found = None
        if found is None:
            skipped += 1
        else:
            samples.append(found)
    return samples, skipped


# ── outages ──────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Outage:
    target: str
    start: datetime  # the first failed probe
    end: datetime  # the first answer after it; the last failed probe when none came
    failures: int
    recovered: bool  # an answer came after the failures

    @property
    def duration_s(self) -> float:
        return (self.end - self.start).total_seconds()


def _close(
    found: list[Outage], target: str, run: list[Sample], answer: Sample | None, need: int
) -> None:
    if len(run) >= need:
        end = answer.ts if answer is not None else run[-1].ts
        found.append(Outage(target, run[0].ts, end, len(run), answer is not None))


def _outages_of(target: str, series: list[Sample], need: int, gap_s: float) -> list[Outage]:
    found: list[Outage] = []
    run: list[Sample] = []
    previous: Sample | None = None
    for sample in series:
        if previous is not None and (sample.ts - previous.ts).total_seconds() > gap_s:
            _close(found, target, run, None, need)  # the log has a hole: the end is unknown
            run = []
        if sample.ok:
            _close(found, target, run, sample, need)
            run = []
        else:
            run.append(sample)
        previous = sample
    _close(found, target, run, None, need)
    return found


def find_outages(
    samples: list[Sample], *, min_failures: int = MIN_FAILURES, gap_s: float = GAP_S
) -> list[Outage]:
    by_target: dict[str, list[Sample]] = {}
    for sample in sorted(samples, key=lambda s: s.ts):
        by_target.setdefault(sample.target, []).append(sample)
    found: list[Outage] = []
    for target, series in by_target.items():
        need = 1 if kind(target) == "carrier" else min_failures
        found += _outages_of(target, series, need, gap_s)
    return sorted(found, key=lambda o: (o.start, o.target))


# ── incidents ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Incident:
    start: datetime
    end: datetime
    outages: tuple[Outage, ...]

    @property
    def targets(self) -> tuple[str, ...]:
        return tuple(sorted({o.target for o in self.outages}))

    @property
    def common(self) -> str:
        """The shallowest layer that failed: what the rest depended on."""
        kinds = {kind(o.target) for o in self.outages}
        return next((layer for layer in LAYERS if layer in kinds), "target")

    @property
    def cause(self) -> str:
        return CAUSES[self.common]

    @property
    def simultaneous(self) -> bool:
        return len(self.targets) > 1


def group_incidents(outages: list[Outage]) -> list[Incident]:
    incidents: list[Incident] = []
    current: list[Outage] = []
    reach: datetime | None = None
    for outage in sorted(outages, key=lambda o: o.start):
        if current and reach is not None and (outage.start - reach).total_seconds() <= SLACK_S:
            current.append(outage)
            reach = max(reach, outage.end)
            continue
        if current and reach is not None:
            incidents.append(Incident(current[0].start, reach, tuple(current)))
        current, reach = [outage], outage.end
    if current and reach is not None:
        incidents.append(Incident(current[0].start, reach, tuple(current)))
    return incidents


# ── per-target statistics ────────────────────────────────────────────────────
@dataclass(frozen=True)
class TargetStats:
    target: str
    samples: int
    answered: int
    min_ms: float | None
    avg_ms: float | None
    max_ms: float | None
    p95_ms: float | None
    outages: int

    @property
    def loss_pct(self) -> float:
        return 100.0 * (self.samples - self.answered) / self.samples if self.samples else 0.0


def _percentile(ordered: list[float], share: float) -> float:
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def _rtt_summary(
    rtts: list[float],
) -> tuple[float | None, float | None, float | None, float | None]:
    """(min, average, max, 95th percentile) of the sorted ``rtts``; None when there are none."""
    if not rtts:
        return None, None, None, None
    return rtts[0], sum(rtts) / len(rtts), rtts[-1], _percentile(rtts, 0.95)


def _one_stats(target: str, series: list[Sample], outage_count: int) -> TargetStats:
    rtts = sorted(s.rtt_ms for s in series if s.ok and s.rtt_ms is not None)
    low, mean, high, p95 = _rtt_summary(rtts)
    return TargetStats(
        target=target,
        samples=len(series),
        answered=sum(1 for s in series if s.ok),
        min_ms=low,
        avg_ms=mean,
        max_ms=high,
        p95_ms=p95,
        outages=outage_count,
    )


def target_stats(samples: list[Sample], outages: list[Outage]) -> list[TargetStats]:
    grouped: dict[str, list[Sample]] = {}
    for sample in samples:
        grouped.setdefault(sample.target, []).append(sample)
    counts = Counter(o.target for o in outages)
    return [
        _one_stats(target, series, counts[target]) for target, series in sorted(grouped.items())
    ]


# ── the summary ──────────────────────────────────────────────────────────────
@dataclass
class Summary:
    first: datetime | None
    last: datetime | None
    samples: int
    skipped: int
    stats: list[TargetStats]
    outages: list[Outage]
    incidents: list[Incident]
    recurrences: list[patterns.Recurrence]
    history_samples: int
    history_days: int
    notes: list[str]


def summarize(run: list[Sample], history: list[Sample], now: datetime, skipped: int = 0) -> Summary:
    """``run`` is what to report; ``history`` (it included) is what recurrence is judged on."""
    outages = find_outages(run)
    past = group_incidents(find_outages(history))
    recurrences = patterns.find_recurrence([i.start for i in past], now=now)
    days = len({s.ts.astimezone().date() for s in history})
    notes: list[str] = []
    if skipped:
        notes.append(f"{skipped} unreadable line(s) in the log were skipped")
    if not recurrences and days < 3:
        notes.append(
            f"the log covers {days} day(s): a time-of-day pattern needs at least 3 days of "
            "outages (run `router watch` again, or from a timer)"
        )
    return Summary(
        first=min((s.ts for s in run), default=None),
        last=max((s.ts for s in run), default=None),
        samples=len(run),
        skipped=skipped,
        stats=target_stats(run, outages),
        outages=outages,
        incidents=group_incidents(outages),
        recurrences=recurrences,
        history_samples=len(history),
        history_days=days,
        notes=notes,
    )


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 2)


def to_dict(summary: Summary, log: str | None) -> dict[str, object]:
    """The JSON of ``router watch --json`` / ``--summarize --json`` (keys are only ever added)."""
    return {
        "schema": SCHEMA_VERSION,
        "log": log,
        "from": _iso(summary.first) if summary.first else None,
        "to": _iso(summary.last) if summary.last else None,
        "samples": summary.samples,
        "skipped_lines": summary.skipped,
        "targets": [
            {
                "target": s.target,
                "samples": s.samples,
                "answered": s.answered,
                "loss_pct": round(s.loss_pct, 2),
                "rtt_ms": {
                    "min": _round(s.min_ms),
                    "avg": _round(s.avg_ms),
                    "max": _round(s.max_ms),
                    "p95": _round(s.p95_ms),
                },
                "outages": s.outages,
            }
            for s in summary.stats
        ],
        "outages": [
            {
                "target": o.target,
                "start": _iso(o.start),
                "end": _iso(o.end),
                "duration_s": round(o.duration_s, 1),
                "failed_probes": o.failures,
                "recovered": o.recovered,
            }
            for o in summary.outages
        ],
        "incidents": [
            {
                "start": _iso(i.start),
                "end": _iso(i.end),
                "duration_s": round((i.end - i.start).total_seconds(), 1),
                "targets": list(i.targets),
                "simultaneous": i.simultaneous,
                "common": i.common,
                "cause": i.cause,
                "confidence": "INFERRED",
            }
            for i in summary.incidents
        ],
        "patterns": [
            {
                "kind": "recurring-time-of-day",
                "at": patterns.clock_text(r.time_of_day_s),
                "spread_s": round(r.spread_s, 1),
                "days": [str(d) for d in r.dates],
                "absent_days": [str(d) for d in r.absent_dates],
            }
            for r in summary.recurrences
        ],
        "history": {"samples": summary.history_samples, "days": summary.history_days},
        "notes": summary.notes,
    }


def _stats_line(s: TargetStats) -> str:
    rtt = "link state" if kind(s.target) == "carrier" else "no answer"
    if s.avg_ms is not None and s.min_ms is not None and s.max_ms is not None:
        rtt = f"rtt {s.min_ms:.1f}/{s.avg_ms:.1f}/{s.max_ms:.1f} ms"
    return (
        f"  {s.target:<32} {s.answered}/{s.samples} answered ({s.loss_pct:.0f} % loss), "
        f"{rtt}, {s.outages} outage(s)"
    )


def _incident_lines(incident: Incident) -> list[str]:
    span = human_duration((incident.end - incident.start).total_seconds())
    ongoing = "" if all(o.recovered for o in incident.outages) else " (not over when the log ended)"
    head = (
        f"  {day_clock(incident.start)} - {clock(incident.end)}  {span}{ongoing}: "
        f"{', '.join(incident.targets)}"
    )
    if not incident.simultaneous:
        return [head]
    return [head, f"      together: likely {incident.cause} [INFERRED]"]


def render(summary: Summary, log: str | None) -> str:
    out: list[str] = []
    if summary.first and summary.last:
        span = human_duration((summary.last - summary.first).total_seconds())
        out.append(
            f"{summary.samples} probes between {day_clock(summary.first)} and "
            f"{clock(summary.last)} ({span})" + (f", log {log}" if log else "")
        )
    else:
        out.append("no probes")
    out += ["", "targets:", *(_stats_line(s) for s in summary.stats)]
    if summary.incidents:
        out += ["", f"outages ({len(summary.incidents)} incident(s)):"]
        for incident in summary.incidents:
            out += _incident_lines(incident)
    else:
        out += ["", "no outage in this run: every target kept answering"]
    for rec in summary.recurrences:
        days = ", ".join(str(d) for d in rec.dates)
        out += [
            "",
            f"pattern: outages recur at about {patterns.clock_text(rec.time_of_day_s)} "
            f"(+-{max(rec.spread_s, 1):.0f} s) on {len(rec.dates)} days ({days}) "
            f"[from {summary.history_days} day(s) of log]",
        ]
    out += [f"note: {note}" for note in summary.notes]
    return "\n".join(out)
