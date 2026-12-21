"""_common — what every router-touching command shares: options, driver opening, output,
and the one path by which a write plan is shown, confirmed and sent.

(The leading underscore keeps the dispatcher from registering this as a command.)
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from .. import credentials, drivers, routers
from .._errors import (
    ConfirmationRequired,
    LoginRefusedError,
    MissingTargetError,
    NetworkError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UsageError,
)
from ..drivers.base import BaseDriver, WritePlan, execute
from ..http import HttpTransport, Transport, render_requests
from ..lan import world as _world
from ..models import to_json

DEFAULT_USERS = {
    "ubee_evw32c": "admin",
    "openwrt": "root",
    "miwifi": "admin",
    "huawei_hg8xxx": "root",
    "tp_link": "admin",
    "mikrotik": "admin",
    "keenetic": "admin",
    "asuswrt": "admin",
}

# Families whose user name has no default: the device names it, so the first login must say it
# (`router login` refuses without `--user`; everything else just finds no stored user).
USER_REQUIRED = {
    "fritzbox": "a FRITZ!Box user is the box's own name (FRITZ!OS shows it for a "
    "password-only box), not admin",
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


def add_router_args(
    p: argparse.ArgumentParser, *, positional: bool = False, all_: bool = False
) -> None:
    """The options every router-addressed command takes. ``positional``: the router selector
    may also be the first argument (only for a command with no other positional);
    ``all_``: the command can run on every stored router (``--all``)."""
    g = p.add_argument_group("router selection")
    if positional:
        g.add_argument(
            "selector",
            nargs="?",
            metavar="ROUTER",
            help=f"which router: {routers.HELP} (default: the stored default, then the gateway)",
        )
    g.add_argument(
        "--router",
        "-r",
        metavar="ROUTER",
        help=f"which router: {routers.HELP}"
        + ("" if positional else " (default: the stored default, then the gateway)"),
    )
    g.add_argument(
        "--host",
        help="a raw router address, instead of a router (default: saved default, then gateway); "
        "it also teaches router-cli which MAC answers there",
    )
    g.add_argument("--driver", help="driver name (default: saved profile, then auto-detect)")
    g.add_argument("--user", help="admin user (default: saved profile, then the driver's default)")
    g.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds (default 8)")
    add_downgrade_arg(g)
    if all_:
        add_all_arg(g)
    add_session_arg(g)
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")


def add_downgrade_arg(g: argparse._ActionsContainer) -> None:
    g.add_argument(
        "--allow-downgrade",
        action="store_true",
        help="send a stored password over plain http although its login was made over https "
        "(a typed --host http://... or ROUTER_CLI_HOST=http://... otherwise refuses: the "
        "password would travel in the clear)",
    )


def add_all_arg(g: argparse._ActionsContainer) -> None:
    g.add_argument(
        "--all",
        action="store_true",
        help="run on every router with a stored login (one section per router; --json: one "
        "object with a result or an error per router); exit code: the first failure's",
    )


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
class _StaleLogin:
    """A stale login is the only one stored for the address a driver was opened at: it is never
    handed out, and a failure for want of a login should name it (``explain_failure``)."""

    driver_was: str  # the family the stale login was saved for
    reason: str
    host: str  # the key it is stored under (`router forget` takes it; a port is part of it)
    ip: str
    driver: str
    detected: bool  # ``driver`` is what GET-only detection named, not a flag or the environment


@dataclass(frozen=True)
class _Opened:
    driver: BaseDriver
    # (driver, where it was named): "--driver", "ROUTER_CLI_DRIVER" or "credentials.json";
    # None when auto-detection chose it
    configured: tuple[str, str] | None
    stale: _StaleLogin | None = None


_OPENED: list[_Opened] = []
_KEEP_SESSION = False


def track(
    driver: BaseDriver,
    args: argparse.Namespace | None = None,
    configured: tuple[str, str] | None = None,
    stale: _StaleLogin | None = None,
) -> BaseDriver:
    global _KEEP_SESSION
    if args is not None and getattr(args, "keep_session", False):
        _KEEP_SESSION = True
    _OPENED.append(_Opened(driver, configured, stale))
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


def selector_of(args: argparse.Namespace) -> str | None:
    """The router selector the user gave: the positional one or ``--router``."""
    positional = getattr(args, "selector", None)
    flagged = getattr(args, "router", None)
    if positional and flagged and positional != flagged:
        raise UsageError(
            what=f"two router selectors: {positional!r} and --router {flagged!r}",
            why="a command talks to one router (use --all for every one)",
            how="give only one",
        )
    return positional or flagged or None


def resolve_target(args: argparse.Namespace) -> routers.Target:
    """Which router this command talks to and where it is now (``--host`` / ROUTER_CLI_HOST,
    else a selector, else the stored default, else the gateway). Resolved once per command;
    says so on stderr when the router moved to another address."""
    found: routers.Target | None = getattr(args, "_target", None)
    if found is None:
        found = routers.resolve(getattr(args, "host", None), selector_of(args))
        args._target = found
    return found


def resolve_host(args: argparse.Namespace) -> str:
    return resolve_target(args).base


def configured_driver(
    args: argparse.Namespace, saved: credentials.Entry | None
) -> tuple[str, str] | None:
    """(driver, where it was set) from ``--driver``, ``ROUTER_CLI_DRIVER`` or the login stored
    for this router in credentials.json; None when nothing names one."""
    explicit = getattr(args, "driver", None)
    if explicit:
        return drivers.get(explicit).name, "--driver"
    from_env = os.environ.get("ROUTER_CLI_DRIVER")
    if from_env:
        return drivers.get(from_env).name, "ROUTER_CLI_DRIVER"
    if saved and saved.driver:
        return drivers.get(saved.driver).name, "credentials.json"
    return None


def detect_driver(base_url: str, transport: Transport) -> str:
    """The driver whose GET-only probe recognises the host (nothing configured names one)."""
    found = drivers.detect(transport)
    if found is None:
        raise UsageError(
            what=f"could not tell which router {base_url} is",
            why="no driver recognised it (GET-only probes)",
            how="pass --driver (see `router drivers`)",
        )
    return found[0]


def resolve_user(args: argparse.Namespace, saved: credentials.Entry | None, driver: str) -> str:
    if saved and not credentials.entry_is_for(saved, driver):
        saved = None  # saved for another driver family
    return (
        getattr(args, "user", None)
        or os.environ.get("ROUTER_CLI_USER")
        or (saved.username if saved else "")
        or default_user(driver)
    )


def default_user(driver: str) -> str:
    """The user a login to this family tries when none was named. A family without a default
    (`USER_REQUIRED`) has none: "" is never a guess that would spend a login attempt."""
    driver = driver.lower()
    driver = drivers.ALIASES.get(driver, driver)  # a hand-written entry may say `avm` or `FRITZBOX`
    if driver in USER_REQUIRED:
        return ""
    return DEFAULT_USERS.get(driver, "admin")


def user_required(driver: str, host: str) -> UsageError:
    """The refusal for a login to a family whose user name must be given."""
    return UsageError(
        what=f"the {driver} login needs a user name",
        why=USER_REQUIRED[driver],
        how=f"pass --user <name>: `router login --driver {driver} --host {host} --user <name>`",
    )


def guard_downgrade(
    args: argparse.Namespace, entry: credentials.Entry | None, base: str, ip: str, source: str
) -> None:
    """Refuse to hand the password stored for an https router to the plain-http ``base`` a user
    typed (``source``: --host, ROUTER_CLI_HOST ...), unless ``--allow-downgrade`` says so; then
    it says so on stderr. A stored https login is pinned: its endpoint is never rebuilt as http.
    (``base`` comes from ``http.normalize_base``, which lowercases the scheme: ``HTTP://`` is
    http to urllib too.)"""
    if entry is None or not entry.pinned_https or not base.startswith("http://"):
        return
    pinned = entry.base_for(ip)
    if not getattr(args, "allow_downgrade", False):
        raise UsageError(
            what=f"{source} names {base}, but the login stored for this router is pinned to "
            f"{pinned}",
            why="its password would go over plain http, in the clear; nothing was sent",
            how=f"use {pinned} (or just the address, which keeps the stored endpoint); to send "
            "the password over http anyway, add --allow-downgrade",
        )
    print(
        f"router: --allow-downgrade: a login here sends the stored password over plain {base}, "
        f"not the pinned {pinned}: it travels in the clear",
        file=sys.stderr,
    )


def _stale_login_at(ip: str, driver: str, detected: bool) -> _StaleLogin | None:
    """The stale login saved for ``ip`` (any port), if there is one."""
    found = next(
        (e for e in credentials.entries(("stale",)) if routers.host_part(e.host) == ip), None
    )
    return (
        _StaleLogin(found.driver, found.reason, found.host, ip, driver, detected) if found else None
    )


def _stale_refusal(stale: _StaleLogin) -> NotLoggedInError:
    """The refusal for a command that needed a login at an address whose only stored login is a
    stale one (saved for another device): never tried, and named, so it is not mistaken for
    "nothing was ever stored"."""
    now = (
        f"the box now answers as {stale.driver}"
        if stale.detected
        else f"the driver in use is {stale.driver}"
    )
    user = " --user <name>" if stale.driver in USER_REQUIRED else ""
    return NotLoggedInError(
        what=f"a stored {stale.driver_was} login for this address is stale: {now}",
        why=(stale.reason or "it was saved for another device") + "; it is not tried",
        how=f"run `router login --driver {stale.driver} --host {stale.ip}{user}` to store one "
        f"for this box (`router forget {stale.host}` drops the stale one)",
    )


def open_driver(args: argparse.Namespace) -> BaseDriver:
    target = resolve_target(args)
    guard_downgrade(args, target.entry, target.base, target.ip, target.source)
    configured = configured_driver(args, target.entry)
    try:
        transport = _world.WORLD.transport(target.base, float(getattr(args, "timeout", 8.0) or 8.0))
        name = configured[0] if configured else detect_driver(target.base, transport)
    except NetworkError as exc:
        if target.pinned:
            raise _pinned_refusal(target.base, exc) from exc
        raise
    if target.pinned:
        _guard_first_contact(transport, target.base)
    still = _StillTheRouter(target.ip, target.entry.macs) if target.entry else None
    if still is not None:
        _verify_relogins(transport, still)
    cls = drivers.get(name)
    user = resolve_user(args, target.entry, name)
    mac = target.entry.mac if target.entry else ""

    def stored() -> tuple[str, str] | None:
        secret = credentials.password_for(mac, name, user) if mac and user else None
        return (user, secret) if secret else None

    handouts = 0

    def creds() -> tuple[str, str] | None:
        """The stored login, for the driver. The first handout follows the identity check that
        found the router; each later one (a renewed session) checks the box again."""
        nonlocal handouts
        found = stored()
        if found and still is not None:
            handouts += 1
            if handouts > 1:
                still.confirm()
        return found

    if configured and stored() and getattr(args, "_driver_verified", None) != name:
        # a stored password is sent only to a box detection names as this driver; a driver
        # chosen by detection just now has been asked already
        require_detected(name, credentials.host_key(target.base), transport, configured[1])

    driver = cls(transport, creds)
    if target.entry:
        driver.pin_flow(target.entry.flow)  # the stored password never goes through a weaker flow
    stale = None if target.entry else _stale_login_at(target.ip, name, detected=configured is None)
    return track(driver, args, configured, stale)


# ── every stored router ──────────────────────────────────────────────────────
def _run_for(
    entry: credentials.Entry, args: argparse.Namespace, run_one: Callable[[argparse.Namespace], int]
) -> tuple[dict[str, Any], str]:
    """Run the command for one stored router: (its result row, what it printed)."""
    one = copy.copy(args)
    one.all, one.selector, one.router, one.host, one._target = False, None, entry.mac, None, None
    row: dict[str, Any] = {"name": entry.name or entry.mac, "mac": entry.mac}
    buffer = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(buffer):
            code = run_one(one)
    except RouterCliError as raised:
        exc = explain_failure(raised) or raised  # before end_sessions() forgets the driver
        code = exc.exit_code
        row["error"] = {"what": exc.what, "why": exc.why, "how": exc.how}
    finally:
        end_sessions()
    target = getattr(one, "_target", None)
    row.update(ip=target.ip if target else None, driver=entry.driver, exit_code=code)
    return row, buffer.getvalue()


def _print_section(row: dict[str, Any], text: str) -> None:
    print(f"== {row['name']} ({row['ip'] or 'not found'}, {row['driver']}) ==")
    if text:
        print(text.rstrip("\n"))
    err = row.get("error")
    if err:
        print(f"router: {err['what']}" + (f" ({err['why']})" if err["why"] else ""))
        if err["how"]:
            print(f"  fix:  {err['how']}")
    print()


def for_each_router(args: argparse.Namespace, run_one: Callable[[argparse.Namespace], int]) -> int:
    """``--all``: run ``run_one`` once per stored router. Text output is one section per
    router; ``--json`` is ``{"routers": [{"name", "mac", "ip", "driver", "exit_code",
    "result" | "error"}]}``. A router that fails does not stop the others; the exit code is
    the first failure's."""
    if selector_of(args) or getattr(args, "host", None) or os.environ.get("ROUTER_CLI_HOST"):
        raise UsageError(
            what="--all together with a router selector or --host",
            why="--all means every stored router",
            how="drop one of them",
        )
    found = routers.stored()
    if not found:
        raise UsageError(
            what="--all: no router has a stored login",
            why="credentials.json holds none",
            how="run `router login` (it logs into every router it finds)",
        )
    as_json = bool(getattr(args, "json", False))
    results: list[dict[str, Any]] = []
    for entry in found:
        row, text = _run_for(entry, args, run_one)
        results.append(row)
        if as_json and text.strip():
            with contextlib.suppress(ValueError):
                row["result"] = json.loads(text)
        elif not as_json:
            _print_section(row, text)
    if as_json:
        emit_json({"routers": results})
    return next((r["exit_code"] for r in results if r["exit_code"]), 0)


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
    *,
    repair_host: str | None = None,
    repair_user: str | None = None,
) -> DriverVerdict:
    """Decide between the driver CONFIGURED for ``host`` (name, where it was set: --driver,
    ROUTER_CLI_DRIVER or credentials.json) and the one whose GET-only probe FOUND the host
    (name, model). A configured driver that is not the one that recognises the host is never
    run against it: its pages answer HTTP 403 and its login can lock the real device.

    ``repair_host`` / ``repair_user`` are what the user typed (``--host https://...:8443``,
    ``--user``): the repair command names them instead of the bare address and the family's
    default user."""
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
    label = drivers.describe(name, model)
    wrong, source = configured
    set_by = {"credentials.json": "stored for this router in credentials.json"}.get(
        source, f"set by {source}"
    )
    detail = f"{wrong} is {set_by}, but {host} is a {label} (driver {name})" + (
        " — the gateway behind this address was replaced (see gateway)" if swapped else ""
    )
    target = repair_host or host
    detect = f"`router detect --host {target}` shows what answers"
    if source == "credentials.json":
        user = repair_user or DEFAULT_USERS.get(name, "<user>")
        fix = (
            f"run `router login --driver {name} --host {target} --user {user}` (the login "
            f"stored for this router names {wrong}); {detect}"
        )
    elif source == "--driver":
        fix = f"drop --driver to auto-detect, or use --driver {name}; {detect}"
    else:
        fix = f"unset {source}, or set it to {name}; {detect}"
    return DriverVerdict(None, False, detail, fix)


def not_this_box(driver: str, source: str, host: str, found: tuple[str, str] | None) -> RouterError:
    """The refusal for a stored (or named) ``driver`` that GET-only detection does not name for
    ``host`` (``found`` is what it did name): what answers instead, the ``router login`` that
    fixes it, and that the stored password was not tried."""
    verdict = judge_driver(host, (driver, source), found, swapped=False)
    if verdict.name is None:  # another driver recognises it: the box was replaced
        return RouterError(
            what=verdict.detail,
            why="the stored credential belongs to the old device and was not tried",
            how=verdict.fix,
        )
    return RouterError(
        what=f"the stored driver {driver} is not what answers at {host}",
        why="GET-only detection does not name it there, so the stored credential was not tried",
        how=f"`router detect --host {host}` names the driver; `router login --driver <it> "
        f"--host {host}` stores a credential for the new box",
    )


def require_detected(
    driver: str, host: str, transport: Transport, source: str = "credentials.json"
) -> None:
    """Raise unless GET-only ``drivers.detect`` names ``driver`` for the box behind
    ``transport``. Every send of a stored password goes through this first: a driver's own
    ``probe`` is not enough (OpenWrt's is a loose LuCI match that a same-MAC firmware swap
    still satisfies, while ``detect`` asks the specific families first). An unreachable box
    raises its NetworkError."""
    found = drivers.detect(transport)
    if found is None or found[0] != drivers.get(driver).name:
        raise not_this_box(driver, source, host, found)


def _stale_failure(error: NotLoggedInError) -> RouterCliError | None:
    """No login was handed out at an address whose only stored login is a stale one: name it.
    A driver's own refusal to send a login (``LoginRefusedError``) is its own message."""
    if isinstance(error, LoginRefusedError):
        return None
    stale = next((o.stale for o in reversed(_OPENED) if o.stale), None)
    return _stale_refusal(stale) if stale else None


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
    if isinstance(error, NotLoggedInError):
        return _stale_failure(error)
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


def _guard_first_contact(transport: Any, base: str) -> None:
    """A transport builds no connection until its first request, so the refusal for a pinned
    https endpoint that never answers is raised from the first request: a failure BEFORE any
    answer (an HTTP error reply is one) is "that endpoint is down" (and nothing is retried over
    http); one after an answer is an ordinary failure and keeps its own message."""
    answered = False

    def guarded(call: Callable[..., str]) -> Callable[..., str]:
        def run(*args: Any, **kwargs: Any) -> str:
            nonlocal answered
            try:
                reply = call(*args, **kwargs)
            except NetworkError as exc:
                if answered:
                    raise
                raise _pinned_refusal(base, exc) from exc
            except RouterCliError:
                answered = True  # an HTTP error reply is still an answer: the endpoint is up
                raise
            answered = True
            return reply

        return run

    for name in ("get", "send"):
        setattr(transport, name, guarded(getattr(transport, name)))


# How long one successful look at the address stands for the next ones.
CONFIRMED_FOR_S = 5.0


class _StillTheRouter:
    """Asks the LAN which MAC answers at ``ip`` and refuses unless it is one of the router's.

    The identity check that found the router (``resolve_target``) covers the FIRST time the
    stored password is handed out and the first login. A session that ends mid-command is
    renewed later, at an address resolved a while ago, and a same-model box that took the address
    meanwhile would pass the driver's own look at the page: so every later handout
    (``creds()``) and every later login request asks again. A handout's look is good for
    ``CONFIRMED_FOR_S`` seconds for other handouts, so a driver that asks for its credentials on
    every action (FRITZ!Box signs each request) does not probe the LAN on every one; a login
    request always looks for itself."""

    def __init__(self, ip: str, macs: Sequence[str]) -> None:
        self.ip, self.macs = ip, macs
        self._confirmed_at = float("-inf")

    def confirm(self, *, fresh: bool = False) -> None:
        """``fresh``: look now, whatever the last look said (a login request: its login may take
        several requests and the box can change between a cached look and the password)."""
        if not fresh and time.monotonic() - self._confirmed_at < CONFIRMED_FOR_S:
            return
        here = _world.WORLD.mac_at(self.ip)
        if here is None or here not in self.macs:
            # not a RouterError: drivers rewrite those as "bad password"
            raise MissingTargetError(
                what=f"{self.ip} no longer answers as the router this login belongs to"
                + (f" (it is {here} now)" if here else " (nothing answers there)"),
                why="the stored password is about to be used again, and sending it to whatever "
                "answers at that address now could hand it to another device",
                how="run the command again (the router is found by its MAC); "
                "`router login` stores a login for a new box",
            )
        self._confirmed_at = time.monotonic()


def _verify_relogins(transport: Any, still: _StillTheRouter) -> None:
    """A session that ended mid-command is renewed by logging in AGAIN: every login request
    after the first is refused unless the box answering is still the router's."""
    logins = 0
    send = transport.send

    def checked(request: Any, *args: Any, **kwargs: Any) -> str:
        nonlocal logins
        if request.kind == "login":
            logins += 1
            if logins > 1:
                still.confirm(fresh=True)
        return str(send(request, *args, **kwargs))

    setattr(transport, "send", checked)  # noqa: B010 - the instance's own method, wrapped


def _pinned_refusal(where: str, error: NetworkError) -> NetworkError:
    """A router whose stored login pinned https that does not answer there: say so, and that
    nothing was tried over plain http (its password would travel in the clear)."""
    return NetworkError(
        what=f"{where} did not answer",
        why=f"{error.why or error.what}. The login stored for this router was made over "
        "https, so router-cli does not fall back to plain http: its password would go in "
        "the clear",
        how="check the router is on and its https port; to use another endpoint log in again: "
        "`router login <router> --host http://<ip>[:port] --refresh` (an explicit choice)",
    )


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


@dataclass(frozen=True)
class Unlisted:
    """What a display read made after a verified write came back with: it failed. The write is
    done and verified; only the listing of the result is missing."""

    error: RouterCliError


def listed(read: Callable[[], Any]) -> Callable[[], Any]:
    """``read`` for ``run_plan(after=...)`` when it only DISPLAYS the result of a write that
    ``execute`` already verified: its failure is reported beside the verified outcome
    (:class:`Unlisted`), not as the command's failure."""

    def show() -> Any:
        try:
            return read()
        except RouterCliError as exc:
            return Unlisted(exc)

    return show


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
    _report_done(plan, base, show, as_json, after() if after else None)
    return 0


def _report_done(plan: WritePlan, base: str, show: bool, as_json: bool, result: Any) -> None:
    """What a sent and verified plan prints. A listing that failed afterwards (:class:`Unlisted`)
    is reported beside the verified change: it is not the command's failure and says nothing
    about "nothing was changed"."""
    unlisted = result if isinstance(result, Unlisted) else None
    if unlisted:
        result = None
    if as_json:
        out = plan_json(plan, base, show, dry_run=False, executed=True)
        if result is not None:
            out["result"] = to_json(result)
        if unlisted:
            failure = unlisted.error
            out["listing_error"] = {"what": failure.what, "why": failure.why, "how": failure.how}
        emit_json(out)
    else:
        print(f"done: {plan.summary}")
        for note in plan.notes:
            print(f"  note: {note}")
    if unlisted:
        print(
            f"router: the change above was applied, but listing the result failed: "
            f"{unlisted.error.what}" + (f" ({unlisted.error.why})" if unlisted.error.why else ""),
            file=sys.stderr,
        )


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
