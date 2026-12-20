"""_common — what every router-touching command shares: options, driver opening, output,
and the one path by which a write plan is shown, confirmed and sent.

(The leading underscore keeps the dispatcher from registering this as a command.)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .. import credentials, drivers
from .._errors import ConfirmationRequired, RouterCliError, RouterError, UsageError
from ..config import default_gateway
from ..drivers.base import BaseDriver, WritePlan, execute
from ..http import HttpTransport, normalize_base, render_requests
from ..models import to_json

DEFAULT_USERS = {
    "ubee_evw32c": "admin",
    "openwrt": "root",
    "miwifi": "admin",
    "huawei_hg8xxx": "root",
}


DRIVER_MISMATCH_NOTE = (
    "exit 10: the driver named for the host (--driver, ROUTER_CLI_DRIVER, credentials.json)\n"
    "is not the one that answers (run `router doctor`; the fix is the `router login` it names)"
)


def driver_epilog(epilog: str | None = None) -> str:
    """``epilog`` followed by the exit code every command that opens a driver can end in."""
    return f"{epilog}\n\n{DRIVER_MISMATCH_NOTE}" if epilog else DRIVER_MISMATCH_NOTE


def parser(prog: str, summary: str, epilog: str | None = None) -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog=f"router {prog}",
        description=summary,
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def add_router_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("router selection")
    g.add_argument("--host", help="router address (default: saved profile, then default gateway)")
    g.add_argument("--driver", help="driver name (default: saved profile, then auto-detect)")
    g.add_argument("--user", help="admin user (default: saved profile, then the driver's default)")
    g.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds (default 8)")
    add_session_arg(g)
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")


def add_session_arg(g: argparse._ActionsContainer) -> None:
    g.add_argument(
        "--keep-session",
        action="store_true",
        help="do not log out of the router afterwards (default: a session router-cli had to "
        "open is closed when the command ends; env ROUTER_CLI_KEEP_SESSION=1)",
    )


# ── session hygiene ──────────────────────────────────────────────────────────
# Every driver a command opens is remembered here; the dispatcher calls end_sessions()
# when the command ends (also on error), which logs out of any admin session a driver had
# to open — unless --keep-session / ROUTER_CLI_KEEP_SESSION asked otherwise. The same record
# is what explain_failure() looks at when the command failed.
@dataclass(frozen=True)
class _Opened:
    driver: BaseDriver
    # (driver, where it was named): "--driver", "ROUTER_CLI_DRIVER" or "credentials.json";
    # None when auto-detection chose it
    configured: tuple[str, str] | None


_OPENED: list[_Opened] = []
_KEEP_SESSION = False


def track(
    driver: BaseDriver,
    args: argparse.Namespace | None = None,
    configured: tuple[str, str] | None = None,
) -> BaseDriver:
    global _KEEP_SESSION
    if args is not None and getattr(args, "keep_session", False):
        _KEEP_SESSION = True
    _OPENED.append(_Opened(driver, configured))
    return driver


def keep_session_requested() -> bool:
    return _KEEP_SESSION or os.environ.get("ROUTER_CLI_KEEP_SESSION", "") not in ("", "0")


def end_sessions() -> list[str]:
    """Log out of every admin session a driver of this command opened; return their hosts."""
    global _KEEP_SESSION
    closed: list[str] = []
    try:
        if keep_session_requested():
            return closed
        for opened in _OPENED:
            try:
                if opened.driver.end_session():
                    closed.append(opened.driver.bare_host)
            except Exception:  # logging out is best effort, never a failure
                continue
        return closed
    finally:
        _OPENED.clear()
        _KEEP_SESSION = False


def add_write_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("writing")
    g.add_argument(
        "--dry-run",
        action="store_true",
        help="print the exact HTTP request(s) instead of sending them",
    )
    g.add_argument("--yes", action="store_true", help="confirm a destructive change")
    g.add_argument(
        "--show-secrets",
        action="store_true",
        help="do not redact passwords/keys in the output",
    )


def resolve_host(args: argparse.Namespace) -> str:
    host = (
        getattr(args, "host", None)
        or os.environ.get("ROUTER_CLI_HOST")
        or credentials.default_host()
        or default_gateway()
    )
    if not host:
        raise UsageError(
            what="no router address",
            why="no --host, no ROUTER_CLI_HOST, no default in credentials.json, no gateway",
            how="pass --host 192.168.0.1 (and run `router login` to remember it)",
        )
    return normalize_base(host)


def configured_driver(args: argparse.Namespace, base_url: str) -> tuple[str, str] | None:
    """(driver, where it was set) from ``--driver``, ``ROUTER_CLI_DRIVER`` or the entry saved
    for this host in credentials.json; None when nothing names one."""
    explicit = getattr(args, "driver", None)
    if explicit:
        return drivers.get(explicit).name, "--driver"
    from_env = os.environ.get("ROUTER_CLI_DRIVER")
    if from_env:
        return drivers.get(from_env).name, "ROUTER_CLI_DRIVER"
    saved = credentials.entry(base_url)
    if saved and saved.driver:
        return drivers.get(saved.driver).name, "credentials.json"
    return None


def detect_driver(base_url: str, transport: HttpTransport) -> str:
    """The driver whose GET-only probe recognises the host (nothing configured names one)."""
    found = drivers.detect(transport)
    if found is None:
        raise UsageError(
            what=f"could not tell which router {base_url} is",
            why="no driver recognised it (GET-only probes)",
            how="pass --driver (see `router drivers`)",
        )
    return found[0]


def resolve_user(args: argparse.Namespace, base_url: str, driver: str) -> str:
    saved = credentials.entry(base_url)
    if saved and not credentials.entry_is_for(saved, driver):
        saved = None  # saved for the device that used to be at this address
    return (
        getattr(args, "user", None)
        or os.environ.get("ROUTER_CLI_USER")
        or (saved.username if saved else "")
        or DEFAULT_USERS.get(driver, "admin")
    )


def open_driver(args: argparse.Namespace) -> BaseDriver:
    base = resolve_host(args)
    transport = HttpTransport(base, timeout=float(getattr(args, "timeout", 8.0) or 8.0))
    configured = configured_driver(args, base)
    name = configured[0] if configured else detect_driver(base, transport)
    cls = drivers.get(name)
    user = resolve_user(args, base, name)

    def creds() -> tuple[str, str] | None:
        secret = credentials.password_for(base, name, user)
        return (user, secret) if secret else None

    return track(cls(transport, creds), args, configured)


# ── a named driver that is not what answers ──────────────────────────────────
@dataclass(frozen=True)
class DriverVerdict:
    """What to conclude about the driver for a host."""

    name: str | None  # the driver the work goes on with; None: stop here
    ok: bool | None
    detail: str
    fix: str


def judge_driver(
    host: str,
    configured: tuple[str, str] | None,
    found: tuple[str, str] | None,
    swapped: bool,
) -> DriverVerdict:
    """Decide between the driver CONFIGURED for ``host`` (name, where it was set: --driver,
    ROUTER_CLI_DRIVER or credentials.json) and the one whose GET-only probe FOUND the host
    (name, model). A configured driver that is not the one that recognises the host is never
    run against it: its pages answer HTTP 403 and its login can lock the real device."""
    if found is None:
        if configured is None:
            return DriverVerdict(
                None,
                False,
                f"could not tell which router {host} is: no driver recognised it (GET-only probes)",
                "pass --driver (see `router drivers`)",
            )
        return DriverVerdict(configured[0], True, f"{configured[0]} (not auto-detected)", "")
    name, model = found
    if configured is None or configured[0] == name:
        return DriverVerdict(name, True, f"{name} (detected {model})", "")
    label = f"{drivers.get(name).vendor} {model}".strip()
    wrong, source = configured
    set_by = {"credentials.json": "saved for this host in credentials.json"}.get(
        source, f"set by {source}"
    )
    detail = f"{wrong} is {set_by}, but {host} is a {label} (driver {name})" + (
        " — the gateway behind this address was replaced (see gateway)" if swapped else ""
    )
    detect = f"`router detect --host {host}` shows what answers"
    if source == "credentials.json":
        user = DEFAULT_USERS.get(name, "admin")
        fix = (
            f"run `router login --driver {name} --host {host} --user {user}` (credentials.json "
            f"holds one entry per host and this one is for the previous device); {detect}"
        )
    elif source == "--driver":
        fix = f"drop --driver to auto-detect, or use --driver {name}; {detect}"
    else:
        fix = f"unset {source}, or set it to {name}; {detect}"
    return DriverVerdict(None, False, detail, fix)


def explain_failure(error: RouterCliError) -> RouterCliError | None:
    """The diagnosis to show instead of ``error`` (the dispatcher calls this when a command
    failed), or None to show ``error`` as it is.

    A driver NAMED for a host — ``--driver``, ``ROUTER_CLI_DRIVER``, or the entry saved in
    credentials.json — is a driver somebody chose earlier, and after a gateway swap it is the
    old device's: its pages answer HTTP 403 and the bare error says nothing of why. When the
    router answered but the command could not use the answer, look at the host the way
    ``router doctor`` does (GET-only probes) and, if another driver recognises it, say what
    ``doctor`` says: the mismatch and the ``router login`` that fixes it.

    Only an answer the driver could not use (``RouterError``) is looked into: a host that did
    not answer (``NetworkError``) is not a wrong driver, and a driver that never asked for
    anything (``NotLoggedInError``) has sent nothing worth a second look."""
    if not isinstance(error, RouterError):
        return None
    for opened in reversed(_OPENED):
        if opened.configured is None:
            continue
        try:
            found = drivers.detect(opened.driver.transport)
        except RouterCliError:
            return None  # it stopped answering since: the original error says what happened
        verdict = judge_driver(opened.driver.bare_host, opened.configured, found, swapped=False)
        if verdict.name is not None:
            return None  # the driver is the one that answers: the failure is something else
        return RouterError(
            what=verdict.detail,
            why=f"the command failed with: {error.what}",
            how=verdict.fix,
        )
    return None


# ── output ───────────────────────────────────────────────────────────────────
def emit_json(data: Any) -> None:
    # codeql[py/clear-text-logging-sensitive-data]
    # Justified: callers pass already-redacted data (secrets are replaced by <hidden> /
    # <redacted> unless --show-secrets was given explicitly by the user).
    print(json.dumps(to_json(data), indent=2, ensure_ascii=False, default=str))


def table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    cells = [[("" if v is None else str(v)) for v in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, v in enumerate(row):
            widths[i] = max(widths[i], len(v))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    for row in cells:
        lines.append("  ".join(v.ljust(widths[i]) for i, v in enumerate(row)).rstrip())
    return "\n".join(lines)


def kv_lines(data: dict[str, Any], indent: str = "") -> str:
    lines = []
    width = max((len(str(k)) for k in data), default=0)
    for k, v in data.items():
        if isinstance(v, dict):
            lines.append(f"{indent}{k}:")
            lines.append(kv_lines(v, indent + "  "))
        elif isinstance(v, list):
            shown = ", ".join(" | ".join(map(str, x)) if isinstance(x, list) else str(x) for x in v)
            lines.append(f"{indent}{str(k).ljust(width)}  {shown or '-'}")
        else:
            shown = "yes" if v is True else "no" if v is False else ("-" if v in (None, "") else v)
            lines.append(f"{indent}{str(k).ljust(width)}  {shown}")
    return "\n".join(lines)


# ── writes ───────────────────────────────────────────────────────────────────
def plan_json(
    plan: WritePlan, base_url: str, show_secrets: bool, dry_run: bool, executed: bool
) -> dict[str, Any]:
    return {
        "dry_run": dry_run,
        "executed": executed,
        "summary": plan.summary,
        "destructive": plan.destructive,
        "verified": plan.verified,
        "requests": [r.to_dict(base_url, show_secrets) for r in plan.requests],
        "then": [d.description for d in plan.deferred],
        "notes": plan.notes,
    }


def print_plan(plan: WritePlan, base_url: str, show_secrets: bool) -> None:
    print(f"plan: {plan.summary}")
    if not plan.verified:
        print("  (request shape inferred, not captured from this firmware)")
    for note in plan.notes:
        print(f"  note: {note}")
    if plan.requests:
        print()
        # codeql[py/clear-text-logging-sensitive-data]
        # Justified: render_requests replaces every secret field with <redacted> unless the
        # user explicitly passed --show-secrets; this is the reviewable dry-run output.
        print(render_requests(plan.requests, base_url, show_secrets))
    for deferred in plan.deferred:
        print(f"\nthen: {deferred.description}")


def run_plan(
    driver: BaseDriver,
    plan: WritePlan,
    args: argparse.Namespace,
    after: Callable[[], Any] | None = None,
) -> int:
    """Show (--dry-run), refuse (destructive without --yes) or send a plan."""
    base = driver.host
    show = bool(getattr(args, "show_secrets", False))
    as_json = bool(getattr(args, "json", False))
    if not plan.steps:
        if as_json:
            emit_json(plan_json(plan, base, show, dry_run=bool(args.dry_run), executed=False))
        else:
            print(plan.summary)
            for note in plan.notes:
                print(f"  note: {note}")
        return 0
    if args.dry_run:
        if as_json:
            emit_json(plan_json(plan, base, show, dry_run=True, executed=False))
        else:
            print("DRY RUN - nothing was sent.")
            print_plan(plan, base, show)
        return 0
    if plan.destructive and not args.yes:
        if not as_json:
            print_plan(plan, base, show)
            print()
        raise ConfirmationRequired(
            what="this change is destructive and needs --yes",
            why=plan.summary,
            how="review the request above (or run with --dry-run), then add --yes",
        )
    transport = driver.transport
    if isinstance(transport, HttpTransport):
        transport.allow_writes = True
    try:
        execute(plan, transport)
    finally:
        if isinstance(transport, HttpTransport):
            transport.allow_writes = False
    result = after() if after else None
    if as_json:
        out = plan_json(plan, base, show, dry_run=False, executed=True)
        if result is not None:
            out["result"] = to_json(result)
        emit_json(out)
    else:
        print(f"done: {plan.summary}")
        for note in plan.notes:
            print(f"  note: {note}")
    return 0


def parse_assignments(items: Sequence[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise UsageError(what=f"{item!r} is not key=value", why="", how="e.g. lease_time=7200")
        out[key.strip()] = value
    return out


def warn(message: str) -> None:
    print(f"router: {message}", file=sys.stderr)
