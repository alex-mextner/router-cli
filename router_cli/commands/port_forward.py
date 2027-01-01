"""port-forward — list, add and remove port forwarding rules."""

from __future__ import annotations

from .._errors import UsageError
from ..drivers.base import Capability
from ..models import PortForward, validate_ipv4
from . import _common as C

NAME = "port-forward"
SUMMARY = "list/add/rm port forwarding rules"

EPILOG = """\
examples:
  router port-forward list
  router port-forward add 8443 192.168.0.25 443 --proto tcp --description web --dry-run
  router port-forward rm 0 --yes
  router port-forward clear --yes

On Huawei, use `list` or preview removal with `router port-forward rm <number> --dry-run`.
Confirm with --yes and the printed --expect-rule. Multiple port ranges can share a rule number.
Huawei does not support adding or clearing rules."""

VERBS = ("list", "add", "rm", "clear")


def _range(text: str) -> tuple[int, int]:
    try:
        start, _, end = text.partition("-")
        lo, hi = int(start), int(end or start)
    except ValueError as exc:
        raise UsageError(
            what=f"{text!r} is not a port or port range", why="", how="e.g. 8080 or 6000-6010"
        ) from exc
    if not 1 <= lo <= hi <= 65535:
        raise UsageError(what=f"bad port range {text!r}", why="ports are 1-65535", how="")
    return lo, hi


def _fmt(start: int, end: int) -> str:
    return str(start) if start == end else f"{start}-{end}"


def _source(rule: PortForward) -> str:
    if rule.source_ip is None and rule.source_port_start is None:
        return "-"
    address = rule.source_ip or "*"
    if rule.source_ip_end:
        address += f"-{rule.source_ip_end}"
    if rule.source_port_start is not None and rule.source_port_end is not None:
        address += f":{_fmt(rule.source_port_start, rule.source_port_end)}"
    return address


def _list(rules: list[PortForward], as_json: bool) -> int:
    if as_json:
        C.emit_json(rules)
        return 0
    if not rules:
        print("(no port forwarding rules)")
        return 0
    filtered = any(rule.source_ip or rule.source_port_start is not None for rule in rules)
    cols = ["#", "external", "to", "proto", "enabled", "description"]
    if filtered:
        cols.append("source")
    rows = []
    for rule in rules:
        external = _fmt(rule.external_start, rule.external_end)
        if rule.external_ip:
            external = f"{rule.external_ip}:{external}"
        cells = [
            rule.index,
            external,
            f"{rule.local_ip}:{_fmt(rule.local_start, rule.local_end)}",
            rule.protocol,
            "yes" if rule.enabled else "no",
            rule.description,
        ]
        if filtered:
            cells.append(_source(rule))
        rows.append(cells)
    print(C.table(cols, rows))
    return 0


def run(argv: list[str]) -> int:
    if not argv or argv[0] not in (*VERBS, "-h", "--help"):
        argv = ["list", *argv]
    top = C.parser(NAME, SUMMARY, EPILOG)
    sub = top.add_subparsers(dest="verb")
    p_list = sub.add_parser("list")
    C.add_router_args(p_list)
    p_add = sub.add_parser("add")
    p_add.add_argument("external", help="external port or range (e.g. 8443 or 6000-6010)")
    p_add.add_argument("ip", help="LAN address to forward to")
    p_add.add_argument("internal", nargs="?", help="internal port or range (default: same)")
    p_add.add_argument("--proto", choices=("tcp", "udp", "both"), default="tcp")
    p_add.add_argument("--description", default="")
    p_add.add_argument("--disabled", action="store_true")
    C.add_router_args(p_add)
    C.add_write_args(p_add)
    p_rm = sub.add_parser("rm")
    p_rm.add_argument("index", type=int, help="rule number from `list`")
    C.add_router_args(p_rm)
    C.add_write_args(p_rm, expect_rule=True)
    p_clear = sub.add_parser("clear")
    C.add_router_args(p_clear)
    C.add_write_args(p_clear)
    args = top.parse_args(argv)

    driver = C.open_driver(args)
    driver.require(Capability.PORT_FORWARD, "port forwarding")
    if args.verb == "list":
        return _list(driver.port_forwards(), args.json)
    if args.verb == "add":
        driver.require(Capability.PORT_FORWARD_ADD, "adding port forwards")
        ext = _range(args.external)
        loc = _range(args.internal) if args.internal else ext
        if loc[1] - loc[0] != ext[1] - ext[0]:
            raise UsageError(what="external and internal ranges differ in size", why="", how="")
        rule = PortForward(
            index=-1,
            local_ip=validate_ipv4(args.ip),
            local_start=loc[0],
            local_end=loc[1],
            external_ip=None,
            external_start=ext[0],
            external_end=ext[1],
            protocol=args.proto,
            description=args.description,
            enabled=not args.disabled,
        )
        plan = driver.plan_port_forward_add(rule)
    elif args.verb == "rm":
        plan = driver.plan_port_forward_remove(args.index)
    else:
        plan = driver.plan_port_forward_remove(None)
    return C.run_plan(driver, plan, args, after=driver.port_forwards)
