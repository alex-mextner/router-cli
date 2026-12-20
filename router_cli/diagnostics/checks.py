"""checks — every check, in the order the report lists their statuses."""

from __future__ import annotations

from .check_devices import check_devices
from .check_dhcp import check_dhcp
from .check_inventory import check_inventory
from .check_link import check_link
from .check_reach import check_reach
from .facts import Contributed, Facts
from .findings import CheckStatus, Finding


def run_checks(
    facts: Facts, contributed: Contributed | None = None
) -> tuple[list[CheckStatus], list[Finding]]:
    """All statuses and all findings (unranked) for ``facts``. ``contributed`` is what other
    modules supply in place of the inventory-only mesh and gateway checks."""
    extra = contributed or Contributed()
    statuses: list[CheckStatus] = []
    findings: list[Finding] = []
    for got_statuses, got_findings in (
        check_link(facts),
        check_dhcp(facts),
        check_reach(facts),
        check_inventory(facts, extra),
    ):
        statuses += got_statuses
        findings += got_findings
    findings += check_devices(facts, extra.devices)
    return statuses + extra.notes, findings
