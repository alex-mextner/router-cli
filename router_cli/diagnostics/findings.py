"""findings — what a diagnosis says: ranked findings, each with evidence and a next step.

A finding is a claim plus the proof for it. ``CONFIRMED`` means something this run (or the
journal it read) actually observed says so; ``INFERRED`` means it follows from observations
but could have another cause, and ``next_check`` is the cheapest way to find out which.
``owner_must_act`` marks what only the person at the router can fix (power-cycle, change a
mode or schedule, replace hardware, grant a privilege) as opposed to what the next run of
the tool, or an agent, can settle.

The JSON shape (:meth:`Report.to_dict`) is a contract, documented in ``docs/diagnose.md``;
``SCHEMA_VERSION`` goes up only when a key is renamed or removed. Adding keys is allowed.

Ranking is: severity, then CONFIRMED before INFERRED, then the newest evidence first, then
the id (so equal findings never reorder between runs).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

SCHEMA_VERSION = 1

Severity = Literal["critical", "warning", "info"]
Confidence = Literal["CONFIRMED", "INFERRED"]
CheckState = Literal["ran", "skipped", "degraded", "unavailable"]

SEVERITIES: tuple[Severity, ...] = ("critical", "warning", "info")
CONFIDENCES: tuple[Confidence, ...] = ("CONFIRMED", "INFERRED")
_SEVERITY_ORDER = {name: rank for rank, name in enumerate(SEVERITIES)}
_CONFIDENCE_ORDER = {name: rank for rank, name in enumerate(CONFIDENCES)}

MAX_EVIDENCE = 10  # a finding quotes a handful of lines, then says how many it left out


def iso(moment: datetime) -> str:
    """ISO-8601 to the second, with the UTC offset the moment carries."""
    return moment.isoformat(timespec="seconds")


@dataclass(frozen=True)
class Evidence:
    """One quoted line or measurement. ``at`` is when it happened, if it has a time."""

    text: str
    at: str | None = None
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"at": self.at, "source": self.source, "text": self.text}


def evidence_at(moment: datetime, text: str, source: str) -> Evidence:
    return Evidence(text=text, at=iso(moment), source=source)


def capped(items: list[Evidence], omitted_label: str) -> tuple[Evidence, ...]:
    """At most ``MAX_EVIDENCE`` items; the rest becomes one "... N more <label>" line."""
    if len(items) <= MAX_EVIDENCE:
        return tuple(items)
    kept = items[: MAX_EVIDENCE - 1]
    more = len(items) - len(kept)
    return (*kept, Evidence(text=f"... {more} more {omitted_label}", source="summary"))


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    title: str
    evidence: tuple[Evidence, ...]
    confidence: Confidence
    next_check: str
    owner_must_act: bool = False
    source: str = "diagnose"

    def newest(self) -> float:
        newest = 0.0
        for item in self.evidence:
            if item.at:
                try:
                    newest = max(newest, datetime.fromisoformat(item.at).timestamp())
                except ValueError:
                    continue
        return newest

    def to_dict(self, rank: int) -> dict[str, Any]:
        return {
            "rank": rank,
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "confidence": self.confidence,
            "owner_must_act": self.owner_must_act,
            "source": self.source,
            "next_check": self.next_check,
            "evidence": [item.to_dict() for item in self.evidence],
        }


def rank(findings: list[Finding]) -> list[Finding]:
    """Most important first; deterministic for equal findings."""
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER[f.severity],
            _CONFIDENCE_ORDER[f.confidence],
            -f.newest(),
            f.id,
            f.title,
        ),
    )


@dataclass(frozen=True)
class CheckStatus:
    """Whether a check ran. ``degraded`` ran with less than it wanted (``detail`` says why)."""

    name: str
    status: CheckState
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


NETWORK_KEYS = ("interface", "address", "subnet", "gateway", "gateway_mac")


@dataclass
class Report:
    generated_at: datetime
    since: str
    active: bool
    network: dict[str, str | None]
    checks: list[CheckStatus]
    findings: list[Finding]

    def ranked(self) -> list[Finding]:
        return rank(self.findings)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = dict.fromkeys(SEVERITIES, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "generated_at": iso(self.generated_at),
            "since": self.since,
            "active": self.active,
            "network": {key: self.network.get(key) for key in NETWORK_KEYS},
            "summary": self.summary(),
            "checks": [check.to_dict() for check in self.checks],
            "findings": [f.to_dict(i) for i, f in enumerate(self.ranked(), start=1)],
        }
