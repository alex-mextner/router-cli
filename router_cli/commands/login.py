"""login — verify the admin password against the router and remember it.

Before anything is asked, the router is looked at with GET requests only: which router it is
(a driver saved for the address does not outvote what actually answers: the device behind an
address can change) and what its login says about itself (a locked or nearly locked login is
refused up front, so no password is typed for nothing). The password is then read with getpass
(or one line from stdin with --password-stdin), checked by logging in ONCE, and only then
written to ``credentials.json`` (0600, in a 0700 directory) keyed by host, together with the
driver and user; that router becomes the default. With ``--store keyring`` the password goes
to the OS keyring instead and the file keeps only the driver and user. It never appears in
argv, the environment or any output.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import warnings
from typing import Any

from .. import credentials, drivers
from .._errors import NotLoggedInError, UsageError
from ..http import HttpTransport
from . import _common as C

NAME = "login"
SUMMARY = "check the admin password against the router and store it"


def _default_users() -> str:
    """ "admin for Ubee Interactive, Xiaomi; root for OpenWrt, Huawei" — from the one table."""
    by_user: dict[str, list[str]] = {}
    for driver, user in C.DEFAULT_USERS.items():
        by_user.setdefault(user, []).append(drivers.get(driver).vendor or driver)
    return "; ".join(f"{user} for {', '.join(names)}" for user, names in by_user.items())


EPILOG = f"""\
what it does, in this order:
  1. looks at the router with GET requests only: which router answers, and (a Huawei ONT)
     what its login says: locked, nearly locked, a login flow router-cli cannot speak
  2. asks for the password: hidden at the prompt, or one line of stdin with --password-stdin
     (never in argv or the environment)
  3. logs in ONCE. A wrong password is never retried, and nothing is stored unless the login
     worked
  4. stores host, driver, user and password in credentials.json (chmod 600), or the password in
     the OS keyring with --store keyring, and makes the router the default one
  5. logs out again: a session router-cli opened is closed (--keep-session leaves it)

the user defaults to {_default_users()}.

Huawei ONT gateways (EchoLife HG8145X6, HG8145V5, HG8245 ...):
  router login --driver huawei_hg8xxx --host 192.168.0.1 --user root
  The password is the web page's one (often on the device's label, or from your ISP). The
  gateway locks its login after 3 bad attempts: router-cli sends yours once, and refuses to
  spend the last spare attempt (log in once in a browser to reset the counter, then run this
  again). A login ends other sessions of the same account, so a browser on the admin pages is
  logged out. Passwords for the old device at an address are not tried on the new one: the
  entry saved for a host belongs to ONE driver, and this command replaces it.

credentials.json format (you may also write it by hand; keep it chmod 600):
  {{"routers": {{"192.168.0.1": {{"driver": "ubee_evw32c", "username": "admin",
                               "password": "..."}}}},
   "default": "192.168.0.1"}}

exit codes: 0 stored, 2 bad usage (no password, the driver named is not what answers),
6 unsupported login flow, 7 unreachable, 8 locked or password rejected."""


def _parser() -> argparse.ArgumentParser:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    p.add_argument("--host", help="router address (default: saved default, then gateway)")
    p.add_argument(
        "--driver", help="driver (default: the one whose GET-only probe recognises the host)"
    )
    p.add_argument("--user", help=f"admin user (default: {_default_users()})")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument(
        "--store", choices=("file", "keyring"), default="file", help="where the password goes"
    )
    p.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    p.add_argument("--no-default", action="store_true", help="do not make this the default router")
    C.add_session_arg(p)
    p.add_argument("--json", action="store_true")
    return p


def _choose_driver(args: argparse.Namespace, base: str, transport: HttpTransport) -> str:
    """The driver to log in with, checked against what the GET-only probes say the host is.

    One named on the command line or in ROUTER_CLI_DRIVER is the user's word, and is refused
    when the probes recognise another family (its login page would not take that login). One
    that is merely SAVED for the address is not trusted over what answers: after a router swap
    the saved entry describes the old device, and this command is how it gets replaced."""
    host = credentials.host_key(base)
    configured = C.configured_driver(args, base)
    found = drivers.detect(transport)
    if configured is None:
        if found is None:
            raise UsageError(
                what=f"could not tell which router {host} is",
                why="no driver recognised it (GET-only probes)",
                how="pass --driver (see `router drivers`)",
            )
        return found[0]
    name, source = configured
    if found is None or found[0] == name:
        return name
    label = f"{drivers.get(found[0]).vendor} {found[1]}".strip()
    if source == "credentials.json":
        print(
            f"{host} is a {label} (driver {found[0]}); credentials.json had {name} for this "
            "address, which was another device. Logging in with the one that answers.",
            file=sys.stderr,
        )
        return found[0]
    raise UsageError(
        what=f"{host} is a {label} (driver {found[0]}), not {name}",
        why=f"{source} names {name}, but that family's GET-only probe does not recognise the host",
        how=f"use --driver {found[0]} (or drop {source} to auto-detect); "
        f"`router detect --host {host}` shows what answers",
    )


def _ask(prompt: str) -> str:
    """The password from the terminal, hidden. getpass falls back to an ECHOING read when the
    terminal cannot hide input; that is an error here, not a warning to scroll past."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning as exc:
        raise UsageError(
            what="cannot ask for the password: this terminal would show it as you type",
            why=str(exc),
            how="run it in a real terminal, or pipe the password: `router login --password-stdin`",
        ) from exc
    except EOFError as exc:
        raise UsageError(
            what="no password was entered", why="the input ended at the prompt", how="try again"
        ) from exc


def _read_password(args: argparse.Namespace, user: str, base: str, name: str) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = _ask(f"password for {user}@{credentials.host_key(base)} ({name}): ")
    if not password:
        raise UsageError(what="empty password", why="nothing was typed", how="try again")
    return password


def _report(args: argparse.Namespace, result: dict[str, Any], title: str) -> None:
    if args.json:
        C.emit_json(result)
        return
    where = result["stored_in"]
    print(f"logged in to {result['host']} as {result['user']} ({title})")
    print(
        f"password stored in {where}"
        + (f" ({result['file']}, mode 0600)" if where == "file" else "")
    )
    replaced = result["replaced"]
    if replaced:
        print(
            f"replaced the login saved for this address ({replaced['driver']}, user "
            f"{replaced['username']}): that was another device"
        )
    print("next: `router doctor` checks everything; `router status` reads the router")


def run(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    base = C.resolve_host(args)
    transport = HttpTransport(base, timeout=args.timeout)
    name = _choose_driver(args, base, transport)
    cls = drivers.get(name)
    user = C.resolve_user(args, base, name)
    # Tracked like any driver: the session this check opens is closed again afterwards
    # (the admin session of some routers is open to the whole LAN) unless --keep-session.
    driver = C.track(cls(transport, None), args)
    note = driver.preflight()
    if note:
        print(note, file=sys.stderr)
    password = _read_password(args, user, base, name)
    try:
        driver.login(user, password)
    except NotLoggedInError as exc:
        raise NotLoggedInError(exc.what, exc.why, f"{exc.how}; nothing was stored") from exc
    previous = credentials.entry(base)
    where, path = credentials.store(
        base,
        name,
        user,
        password,
        prefer=args.store,
        # An access point / mesh node is never the router the other commands should talk to.
        make_default=not args.no_default and not cls.access_point,
    )
    stale = previous if previous and not credentials.entry_is_for(previous, name) else None
    result = {
        "host": credentials.host_key(base),
        "driver": name,
        "user": user,
        "verified": True,
        "stored_in": where,
        "file": str(path),
        "replaced": {"driver": stale.driver, "username": stale.username} if stale else None,
    }
    _report(args, result, cls.title)
    return 0
