"""leases — DHCP leases, with static reservations marked (and listed even when offline)."""

from __future__ import annotations

import sys

from .._errors import RouterCliError
from ..drivers.base import BaseDriver, Capability
from ..models import Lease
from . import _common as C
from .devices import _ip_key

NAME = "leases"
SUMMARY = "DHCP leases and static reservations"


def _read(driver: BaseDriver, reserved_only: bool) -> list[Lease]:
    """The leases to show. ``--reserved`` asks only for what it lists: when the dynamic leases
    cannot be read the static reservations are still shown (as the router's own table of them,
    with what only the lease table knows -- active, expires -- unknown) instead of failing."""
    try:
        leases = driver.leases()
    except RouterCliError as exc:
        if not (reserved_only and driver.supports(Capability.RESERVE)):
            raise
        print(
            f"router: the lease table could not be read ({exc.what}); showing the static "
            "reservations only (active / expires unknown)",
            file=sys.stderr,
        )
        return [
            Lease(mac=r.mac, ip=r.ip, hostname=r.name, kind="reservation", active=False)
            for r in driver.reservations()
        ]
    return [lease for lease in leases if lease.kind == "reservation"] if reserved_only else leases


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, C.driver_epilog())
    C.add_router_args(p)
    p.add_argument("--reserved", action="store_true", help="only static reservations")
    args = p.parse_args(argv)
    driver = C.open_driver(args)
    driver.require(Capability.LEASES)
    leases = _read(driver, reserved_only=args.reserved)
    leases = sorted(leases, key=lambda lease: _ip_key(lease.ip))
    if args.json:
        C.emit_json(leases)
        return 0
    print(
        C.table(
            ["mac", "ip", "kind", "active", "expires", "hostname"],
            [
                [x.mac, x.ip, x.kind, "yes" if x.active else "no", x.expires, x.hostname]
                for x in leases
            ],
        )
    )
    return 0
