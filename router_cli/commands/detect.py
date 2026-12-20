"""detect — which router is at this address? (GET-only probes, no login).

The probes run in the registry's order (see ``drivers.DRIVERS``) and share one GET per page;
the answer is the first family that recognises the host: driver, model, vendor.
"""

from __future__ import annotations

from .. import drivers
from ..lan import world as _world
from . import _common as C

NAME = "detect"
SUMMARY = "identify the router model and driver at a host (no login)"


EPILOG = """\
Sends GET requests only (at most one per page, shared by every driver's probe) and never
logs in. The first family in the registry's order that recognises the host answers:
`router drivers` lists them. Exit codes: 0 recognised, 4 not recognised by any driver,
7 unreachable. The login state of a Huawei ONT (locked, bad attempts) is in `router doctor`."""


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    p.add_argument("--host", help="router address (default: saved default, then gateway)")
    p.add_argument("--router", "-r", metavar="ROUTER", help="which router (IP, MAC, name, ...)")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    base = C.resolve_host(args)
    found = drivers.detect(_world.WORLD.transport(base, args.timeout))
    family = drivers.get(found[0]) if found else None
    result = {
        "host": base,
        "driver": found[0] if found else None,
        "model": found[1] if found else None,
        "vendor": (family.vendor or None) if family else None,
        "title": family.title if family else None,
    }
    if args.json:
        C.emit_json(result)
    elif found:
        vendor, model = str(result["vendor"] or ""), str(result["model"])
        who = f"{vendor} {model}" if vendor and vendor.lower() not in model.lower() else model
        print(f"{base}: {who} -> driver {result['driver']} ({result['title']})")
    else:
        print(f"{base}: not recognised by any driver (see `router drivers`)")
    return 0 if found else 4
