"""login — verify the admin password of the routers on the LAN and remember it.

``router login`` with no argument looks for every router: the stored ones, the inventory's
devices that netprint classifies as router / access point / network gear, the default
gateway, and every web host whose GET-only driver probe matches. It lists them (name, MAC,
address, driver, login state) and logs into each in turn; ``router login <ip|mac|name|driver|
model>`` narrows it, ``--host`` names a raw address, ``--list`` only prints the table.

For each router, before anything is asked, it is looked at with GET requests only: which
driver recognises it (a driver saved for it does not outvote what actually answers) and what
its login says about itself (a locked or nearly locked login is refused up front, so no
password is typed for nothing). A router that already has a login stored is left alone and NO
login is sent to it (its GET-only look still happens; ``--check`` tries the stored login once,
``--refresh`` or ``--password-stdin`` replaces it): a Huawei login ends the browser's admin
session and a wrong password spends one of its three attempts. The password is read with
getpass (or one line from stdin with ``--password-stdin``, for one router), checked by logging
in with one attempt, and only then written to ``credentials.json`` (0600, in a 0700 directory)
keyed by the router's MAC, with its driver, user and every MAC it reports. A rejected typed
password is asked for again immediately for the same router without resending it automatically;
a driver preflight runs before every new prompt, so a lockout boundary stops the retry and
``--password-stdin`` makes one attempt. A successful login removes a stale login left at that
address by an earlier device. With ``--store keyring`` the password goes to the OS keyring
instead and the file keeps only the rest. It never appears in argv, the environment or any
output. What the login learned (MACs, brand, model, name) is written to the inventory.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import sqlite3
import sys
import warnings
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .. import credentials, drivers, routers
from .._errors import (
    EXIT_OK,
    LoginRefusedError,
    MissingTargetError,
    NetworkError,
    NotLoggedInError,
    RouterCliError,
    UsageError,
)
from ..lan import world as _world
from ..models import is_ipv4, is_mac
from . import _common as C

NAME = "login"
SUMMARY = "log into the routers on the LAN (or the one named) and store the passwords"

# A Xiaomi mesh shares one admin password across its nodes.
SHARED_PASSWORD_DRIVERS = frozenset({"miwifi"})
MAX_PASSWORD_ATTEMPTS = 3
ISSUES_URL = "https://github.com/alex-mextner/router-cli/issues"


def _default_users() -> str:
    """ "admin for Ubee Interactive, Xiaomi; root for OpenWrt, Huawei" — from the one table."""
    by_user: dict[str, list[str]] = {}
    for driver, user in C.DEFAULT_USERS.items():
        by_user.setdefault(user, []).append(drivers.get(driver).vendor or driver)
    shown = [f"{user} for {', '.join(names)}" for user, names in by_user.items()]
    needs_user = [drivers.get(d).vendor or d for d in C.USER_REQUIRED]
    if needs_user:
        shown.append(f"none for {', '.join(needs_user)} (pass --user)")
    return "; ".join(shown)


EPILOG = f"""\
which routers: with no argument, every router router-cli can find: stored logins, the
inventory's router / access-point / network-gear devices (netprint decides), the default
gateway, and web hosts whose driver probe matches (an address the inventory remembers is asked
which MAC answers there first: a box that left is not offered). Narrow it with a selector (an
IP, a MAC of the router, a name, a driver, a model) or --only; `--list` prints the table and
stops without sending a login:
  name  mac  address  driver/model  login (none / stored / stale / stored, not on the LAN)
`--list --check` also tries each stored login once (ok / stored-but-failing): a real login per
router, so it is opt-in. A stale login left for this address by an earlier device is not shown
as this router's login and is removed after a successful login here. A name or MAC that matches
several routers is an error that lists them; a driver or a model selects the whole group.
A router netprint recognises but no driver speaks is listed with what netprint says; report
it at {ISSUES_URL}.

what it does for each, in this order:
  1. looks at the router with GET requests only: which driver recognises it, and (a Huawei
     ONT) what its login says: locked, nearly locked, a login flow router-cli cannot speak
  2. skips it when a login is stored, sending nothing (--check tries the stored login once;
     --refresh or --password-stdin replaces it)
     (a login pinned to https that is replaced over a typed http:// --host loses its pin;
     stderr says so, naming both endpoints, before the password is sent)
  3. asks for the password: hidden at the prompt, or one line of stdin with --password-stdin
     (one router; never in argv or the environment). For a Xiaomi mesh it offers the same
     password for the other nodes
  4. sends each password with one login. After a rejected typed password it looks again
     (preflight) and asks for another one immediately, but never resends the rejected password
     automatically and stops at the driver's lockout boundary; --password-stdin never re-reads.
     Nothing is stored unless the login worked
  5. stores the router under its MAC (the one ARP shows for its address: Linux's neighbour
     table; a router that shows none cannot be logged into, and nothing is asked), with driver,
     user and password in credentials.json (chmod 600), or the password in the OS keyring with
     --store keyring
  6. logs out again: a session router-cli opened is closed (--keep-session leaves it)
It says where the host and the driver came from; a driver saved for the router that the probe
contradicts is reported and not used.

the user defaults to {_default_users()}.

Huawei ONT gateways (EchoLife HG8145X6, HG8145V5, HG8245 ...):
  router login --driver huawei_hg8xxx --host 192.168.0.1 --user root
  The password is the web page's one (often on the device's label, or from your ISP). The
  gateway locks its login after 3 bad attempts: router-cli tries each password once, asks again
  after a rejection only while it will not spend the last spare attempt, and never resends a
  rejected password automatically (log in once in a browser to reset the counter, then run this
  again). A login ends other sessions of the same account, so a browser on the admin pages is
  logged out.

credentials.json format (version 2; written by this command, the old IP-keyed file is
migrated once and kept as credentials.json.v1.bak):
  {{"version": 2,
   "routers": {{"02:00:00:00:00:01": {{"name": "gateway", "macs": ["02:00:00:00:00:01"],
                                    "driver": "huawei_hg8xxx", "username": "root",
                                    "password": "..."}}}},
   "default": "02:00:00:00:00:01"}}

exit codes: 0 stored (or nothing to do), 2 bad usage (no password, the driver named is not
what answers), 6 unsupported login flow, 7 unreachable, 8 locked or password rejected (with
several routers: the first failure's)."""


def _parser() -> argparse.ArgumentParser:
    p = C.parser(NAME, SUMMARY, epilog=EPILOG)
    p.add_argument(
        "selector",
        nargs="?",
        metavar="ROUTER",
        help=f"only this router: {routers.HELP} (default: every router found)",
    )
    p.add_argument(
        "--only",
        "--router",
        "-r",
        dest="router",
        metavar="ROUTER",
        help="same as the positional ROUTER",
    )
    p.add_argument(
        "--list",
        action="store_true",
        help="print the routers found and exit (sends no login: a stored one shows as `stored`)",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help="try each stored login once: with --list the state is ok / stored-but-failing, "
        "otherwise a working one is left alone and a rejected one is asked for again. One real "
        "login per router: it ends a Huawei admin session in a browser, and a wrong password "
        "spends one of its three attempts. Without --check a stored login is never sent",
    )
    p.add_argument(
        "--refresh",
        action="store_true",
        help="ask for a new password for a router that already has a login stored (nothing is "
        "tried first). With a typed http:// --host it REPLACES an https pin: the new login is "
        "stored with http (stderr names the old and the new endpoint before the password is "
        "sent)",
    )
    p.add_argument("--host", help="a raw router address (instead of looking for routers)")
    p.add_argument(
        "--driver", help="driver (default: the one whose GET-only probe recognises the host)"
    )
    p.add_argument("--user", help=f"admin user (default: {_default_users()})")
    p.add_argument("--name", help="a name for the router (default: its model)")
    p.add_argument("--timeout", type=float, default=8.0)
    C.add_downgrade_arg(p)
    p.add_argument(
        "--store", choices=("file", "keyring"), default="file", help="where the password goes"
    )
    p.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from stdin (for exactly one router)",
    )
    p.add_argument("--no-default", action="store_true", help="do not make this the default router")
    C.add_session_arg(p)
    p.add_argument("--json", action="store_true")
    return p


# ── what to log into ─────────────────────────────────────────────────────────
@dataclass
class Item:
    ip: str
    mac: str | None
    router: routers.Router | None
    found: tuple[str, str] | None  # (driver, model): what the GET-only probes recognised
    host_from: str
    reachable: bool = True
    stale: credentials.Entry | None = None
    netprint: str = ""  # what netprint calls it
    gateway: bool = False
    make_default: bool = False
    base: str = ""  # the endpoint the GET-only look used (scheme and port included)

    @property
    def endpoint(self) -> str:
        """Where the login goes: exactly what was looked at, never a rebuilt ``http://ip``."""
        return self.base or f"http://{self.ip}"

    @property
    def stored(self) -> credentials.Entry | None:
        if self.router and self.router.entry:
            return self.router.entry
        return credentials.entry(self.mac) if self.mac else None

    @property
    def name(self) -> str:
        return (self.router.shown() if self.router else "") or self.ip

    @property
    def model(self) -> str:
        return (self.found[1] if self.found else "") or (self.router.model if self.router else "")


class NothingToSend(NotLoggedInError):
    """The stored login cannot be sent (no user name, no password): it was never tried, so it
    has not failed."""


def _incomplete(stored: credentials.Entry, name: str) -> bool:
    """A stored login without the user name its family has no default for (FRITZ!Box): it
    cannot be sent, and ``router login --user <name>`` completes it."""
    return not stored.username and not C.default_user(name)


def _stored_or_plain(entry: credentials.Entry | None, ip: str | None) -> str:
    """Where a login to the router at ``ip`` goes: the endpoint its stored login succeeded on
    (an https router is never asked over http), else plain http."""
    if not ip:
        return ""
    return entry.base_for(ip) if entry else f"http://{ip}"


def _item_of(c: routers.Candidate) -> Item:
    return Item(
        ip=c.ip or "",
        mac=c.router.mac,
        router=c.router,
        found=c.found,
        host_from=", ".join(c.why),
        reachable=c.reachable,
        stale=c.stale,
        netprint=c.router.label or c.router.category,
        gateway="default gateway" in c.why,
        base=_stored_or_plain(c.router.entry, c.ip),
    )


def _upgraded_base(asked: str, transport: Any) -> str:
    """``asked``, or the https base of the same host that ``transport`` was redirected to."""
    asked_parts = urlsplit(asked)
    used = str(getattr(transport, "base_url", "") or asked)
    used_parts = urlsplit(used)
    upgraded = (
        asked_parts.scheme == "http"
        and used_parts.scheme == "https"
        and used_parts.hostname == asked_parts.hostname
    )
    return used if upgraded else asked


def _stale_at(ip: str) -> credentials.Entry | None:
    return next(
        (e for e in credentials.entries(("stale",)) if credentials.host_address(e.host) == ip),
        None,
    )


def _raw_item(host: str, source: str, timeout: float) -> Item:
    """A raw address: its MAC is learned and the GET-only probes are asked (an unreachable
    host is a NetworkError here, before any prompt)."""
    target = routers.raw_target(host, source)
    transport = _world.WORLD.transport(target.base, timeout)
    found = drivers.detect(transport)
    return Item(
        ip=target.ip,
        mac=target.mac,
        router=target.router,
        found=found,
        host_from=source,
        stale=_stale_at(target.ip),
        gateway=target.ip == _world.WORLD.gateway(),
        # where the probes ended up: a router that redirects http to https is asked over https
        # from here on, not over the http address that was typed
        base=_upgraded_base(target.base, transport),
    )


def _selected_items(selector: str, timeout: float) -> list[Item]:
    """The routers a selector narrows ``login`` to (several are fine for a driver or a model):
    chosen among everything ``login`` would offer without one."""
    if is_ipv4(selector.strip()):
        return [_raw_item(selector.strip(), "the selector", timeout)]
    cands = routers.candidates()
    kind, found = routers.matches(selector, [c.router for c in cands])
    if not found:
        raise routers.no_match(selector.strip(), [c.router for c in cands])
    if len(found) > 1 and kind not in ("driver", "model"):
        # a family or a model names a group; a name or a MAC names one router
        raise routers.ambiguous(selector.strip(), found, kind)
    return [_item_of(c) for c in cands if c.router in found]


# ── the table ────────────────────────────────────────────────────────────────
def _what(item: Item) -> str:
    if item.found:
        label = drivers.describe(*item.found)
        return f"{item.found[0]} ({label})"
    if item.router and item.router.driver and item.stored:
        return item.router.driver
    return f"no driver (netprint says: {item.netprint or 'unknown'})"


def _state(item: Item, args: argparse.Namespace, check: bool) -> str:
    """none / stale / stored (a login is stored; not tried) / stored, not on the LAN; with
    ``check`` the stored login is tried once and the state is ok / stored-but-failing (a login that
    cannot be sent at all is ``incomplete``, never ``stored-but-failing``). Checking
    costs one real login per router (a Huawei's ends the browser's session and a wrong password
    spends one of its three attempts), so it is never done unasked."""
    stored = item.stored
    if stored is None:
        return "none"
    if not item.reachable or not item.ip:
        return "stored, not on the LAN"
    name = item.found[0] if item.found else stored.driver
    if not name or not credentials.entry_is_for(stored, name):
        return "stale"
    if _incomplete(stored, name):
        return "incomplete (no user name stored: `router login --user <name>`)"
    if not check:
        return "stored"
    try:
        _verify_stored(args, item, name, stored)
    except NothingToSend as exc:
        return f"incomplete ({exc.what})"
    except LoginRefusedError as exc:  # nothing was sent: the stored password is not known bad
        return f"refused ({exc.what})"
    except NotLoggedInError:
        return "stored-but-failing"
    except RouterCliError as exc:
        return f"unverified ({exc.what})"
    return "ok"


def _table(items: list[Item], states: dict[str, str]) -> list[list[str]]:
    return [
        [
            i.name,
            i.mac or "-",
            i.ip or "-",
            _what(i),
            states.get(i.mac or i.ip, ""),
        ]
        for i in items
    ]


# ── one router ───────────────────────────────────────────────────────────────
def _ask(prompt: str) -> str:
    """The password from the terminal, hidden. getpass falls back to an ECHOING read when the
    terminal cannot hide input; that is an error here, not a warning to scroll past."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning as exc:
        raise NoTerminal(
            what="cannot ask for the password: this terminal would show it as you type",
            why=str(exc),
            how="run it in a real terminal, or pipe the password: `router login --password-stdin`",
        ) from exc
    except EOFError as exc:
        raise UsageError(
            what="no password was entered", why="the input ended at the prompt", how="try again"
        ) from exc


class NoTerminal(UsageError):
    """No terminal to ask on: there is no point asking the next router either."""


def _confirm(question: str) -> bool:
    """The question goes to stderr, so a ``--json`` result on stdout stays one document."""
    print(f"{question} [y/N] ", end="", file=sys.stderr, flush=True)
    try:
        return input().strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _read_password(args: argparse.Namespace, user: str, item: Item, name: str) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        who = f"{name}, {item.name}" if item.name != item.ip else name
        password = _ask(f"password for {user}@{item.ip} ({who}): ")
    if not password:
        raise UsageError(what="empty password", why="nothing was typed", how="try again")
    return password


def _provenance(item: Item, name: str, source: str) -> None:
    print(
        f"{item.ip}: host from {item.host_from or 'the address given'}; driver {name} "
        f"from {source}",
        file=sys.stderr,
    )


def _choose_driver(args: argparse.Namespace, item: Item) -> str:
    """The driver to log in with, checked against what the GET-only probes say the host is.

    One named on the command line or in ROUTER_CLI_DRIVER is the user's word, and is refused
    when the probes recognise another family (its login page would not take that login). One
    that is merely STORED for the router is not trusted over what answers (a firmware swap,
    a hand-edited file): the contradiction is reported and the probe wins."""
    configured = C.configured_driver(args, None)
    found, stored = item.found, item.stored
    if configured is not None:
        name, source = configured
        if found is None or found[0] == name:
            _provenance(item, name, source)
            return name
        label = drivers.describe(*found)
        raise UsageError(
            what=f"{item.ip} is a {label} (driver {found[0]}), not {name}",
            why=f"{source} names {name}, but that family's GET-only probe does not recognise "
            "the host",
            how=f"use --driver {found[0]} (or drop {source} to auto-detect); "
            f"`router detect --host {item.ip}` shows what answers",
        )
    if found is None:
        if stored and stored.driver and item.reachable:
            name = drivers.get(stored.driver).name
            _provenance(item, name, "the stored login (no driver probe recognised the host)")
            return name
        raise UsageError(
            what=f"could not tell which router {item.ip} is",
            why="no driver recognised it (GET-only probes)"
            + (f"; netprint says: {item.netprint}" if item.netprint else ""),
            how="pass --driver (see `router drivers`); if none fits, a driver for it is "
            f"welcome: {ISSUES_URL}",
        )
    if stored and stored.driver and not credentials.entry_is_for(stored, found[0]):
        print(
            f"{item.ip} is a {drivers.describe(*found)} (driver {found[0]}); "
            f"the login stored for this MAC names {stored.driver}, which the probe contradicts: "
            "not used. Logging in with the one that answers.",
            file=sys.stderr,
        )
    _provenance(item, found[0], "the GET-only probe")
    return found[0]


def _user_for(args: argparse.Namespace, item: Item, name: str) -> str:
    user = C.resolve_user(args, item.stored, name)
    if not user and name in C.USER_REQUIRED:
        raise C.user_required(name, item.endpoint)
    return user


def _open(args: argparse.Namespace, item: Item, name: str) -> Any:
    transport = _world.WORLD.transport(item.endpoint, args.timeout)
    # Tracked like any driver: the session this check opens is closed again afterwards
    # (the admin session of some routers is open to the whole LAN) unless --keep-session.
    return C.track(drivers.get(name)(transport, None), args)


def _require_identified(item: Item, name: str, transport: Any) -> None:
    """A stored password is sent only to a box that GET-only detection names as ``name``, asked
    now (a probe an earlier step could not answer, or answered as nothing known, is no reason to
    trust the stored driver: a Huawei counts every wrong login against a lockout of three)."""
    why = "the stored password is only sent to a box that GET-only detection names as " + name
    how = "check that the router is on and reachable, then run the command again"
    try:
        found = drivers.detect(transport)
    except NetworkError as exc:  # exit 7, like any unreachable router; nothing was sent
        raise NetworkError(
            what=f"could not identify the box at {item.ip} ({exc.why or exc.what}), "
            "no login was sent",
            why=why,
            how=how,
        ) from exc
    if found is None:
        raise LoginRefusedError(
            what=f"could not identify the box at {item.ip} (no driver recognised it), "
            "no login was sent",
            why=why,
            how=how,
        )
    if found[0] != drivers.get(name).name:
        raise C.not_this_box(name, "credentials.json", item.ip, found)


def _verify_stored(
    args: argparse.Namespace, item: Item, name: str, stored: credentials.Entry
) -> None:
    """One login with the stored password; NotLoggedInError when it is not accepted."""
    user = C.resolve_user(args, item.stored, name)
    if not user:  # a family with no default user (FRITZ!Box) and none stored: nothing to try
        raise NothingToSend(
            what="a stored login without a user name", why="", how="log in again with --user"
        )
    secret = credentials.password_for(stored.mac, name, user)
    if not secret:
        raise NothingToSend(what="a stored login without a password", why="", how="log in again")
    C.guard_downgrade(args, stored, item.endpoint, item.ip, item.host_from or "the address given")
    driver = _open(args, item, name)
    _require_identified(item, name, driver.transport)
    driver.pin_flow(stored.flow)  # the stored password never goes through a weaker flow
    driver.preflight()
    try:
        driver.login(user, secret)
    finally:
        C.end_sessions()


def _free_name(wanted: str, mac: str) -> str:
    """``wanted`` unless another stored router already has it."""
    taken = {e.name.casefold() for e in credentials.entries() if e.mac != mac and e.name}
    if not wanted or wanted.casefold() not in taken:
        return wanted
    return f"{wanted}-{mac[-5:].replace(':', '')}"


Shared = dict[str, tuple[str, set[str]]]  # driver -> (a password the user typed, who may get it)


def _not_found(item: Item) -> NetworkError:
    return NetworkError(
        what=f"could not find router {item.name!r} on the LAN",
        why="it has a stored login but nothing answered as it (cache, neighbour table, inventory)",
        how="check that it is powered and on this network; `router login --list` shows what "
        "is visible",
    )


def _no_mac(item: Item) -> UsageError:
    return UsageError(
        what=f"cannot tell the MAC address of {item.ip}",
        why="nothing answered ARP for it (a router behind another router, an address "
        "reached through a tunnel, or an OS whose neighbour table router-cli cannot read: "
        "it reads Linux's)",
        how="run it from a machine on the router's own LAN; logins are bound to a MAC, so "
        "nothing was asked or sent",
    )


def _stored_login_is_enough(args: argparse.Namespace, item: Item, name: str) -> str:
    """ "" (go on and ask for a password), ``already-stored`` (a login is stored and nothing was
    sent: it is neither tried nor replaced) or ``already-ok`` (``--check`` tried it and it works).

    A stored password is only SENT when the user asks (``--check``): a Huawei login ends the
    browser's admin session and a wrong password spends one of its three attempts. A
    password given on stdin, or ``--refresh``, replaces the stored one without trying it."""
    stored = item.stored
    if not stored or args.refresh or args.password_stdin:
        return ""
    if not credentials.entry_is_for(stored, name) or not item.reachable:
        return ""
    if _incomplete(stored, name):  # nothing could ever be sent with it: this login completes it
        return ""
    if not args.check:
        return "already-stored"
    try:
        _verify_stored(args, item, name, stored)
    except NothingToSend as exc:
        print(
            f"{item.ip}: the stored login is incomplete ({exc.what}); asking again", file=sys.stderr
        )
        return ""
    except LoginRefusedError:
        # the driver would not send a login (a lock, a weaker flow than the stored one): a fresh
        # driver that has not seen that would walk around it, and another password cannot help
        raise
    except NotLoggedInError as exc:
        print(
            f"{item.ip}: the stored login is not accepted any more ({exc.what}); asking again",
            file=sys.stderr,
        )
        return ""
    return "already-ok"


def _preflight_before_prompt(driver: Any) -> None:
    try:
        driver.preflight()
    except LoginRefusedError as stop:
        raise LoginRefusedError(stop.what, stop.why, f"{stop.how}; nothing was stored") from stop


def _ask_own_password(
    args: argparse.Namespace,
    item: Item,
    user: str,
    name: str,
    driver: Any,
    exc: NotLoggedInError,
) -> str:
    """After a rejected shared password: check the lockout and ask for this router's own."""
    try:
        _preflight_before_prompt(driver)
    except LoginRefusedError:
        print(
            f"{item.ip}: the shared password was not accepted ({exc.what}); "
            "not asking for another one",
            file=sys.stderr,
        )
        raise
    print(
        f"{item.ip}: the shared password was not accepted ({exc.what}); asking for "
        "this router's own",
        file=sys.stderr,
    )
    return _read_password(args, user, item, name)


def _next_password(
    args: argparse.Namespace,
    item: Item,
    user: str,
    name: str,
    driver: Any,
    exc: NotLoggedInError,
    attempts: int,
) -> str:
    """After a rejected typed password: refuse at the cap or lockout, else ask for a new one."""
    if args.password_stdin:
        raise NotLoggedInError(exc.what, exc.why, f"{exc.how}; nothing was stored") from exc
    if attempts >= MAX_PASSWORD_ATTEMPTS:
        raise NotLoggedInError(
            exc.what,
            exc.why,
            f"{exc.how}; stopped after {attempts} attempts; nothing was stored",
        ) from exc
    try:
        _preflight_before_prompt(driver)
    except LoginRefusedError:
        print(f"{item.ip}: the password was not accepted ({exc.what}: {exc.why})", file=sys.stderr)
        raise
    print(
        f"{item.ip}: the password was not accepted ({exc.what}: {exc.why}); asking again",
        file=sys.stderr,
    )
    return _read_password(args, user, item, name)


def _authenticate(
    args: argparse.Namespace, item: Item, name: str, user: str, shared: Shared, driver: Any
) -> tuple[str, bool]:
    """Log in with one password at a time. A shared password this router rejects falls back to
    asking for its own. A rejected typed password is asked again immediately, up to the cap and
    only while the driver's preflight allows another attempt; stdin is never re-read."""
    typed = False
    password, approved = shared.get(name, ("", set()))
    if not password or item.mac not in approved:
        password, typed = _read_password(args, user, item, name), True
    attempts = 0
    while True:
        attempts += 1
        try:
            driver.login(user, password)
            return password, typed
        except NotLoggedInError as exc:
            if not typed:
                password = _ask_own_password(args, item, user, name, driver, exc)
                typed = True
            else:
                password = _next_password(args, item, user, name, driver, exc, attempts)


def _offer_sharing(
    args: argparse.Namespace, name: str, password: str, others: list[Item], shared: Shared
) -> None:
    """After a typed password on a mesh node: ask (naming each router) whether the same one is
    tried on the others; only those named may receive it."""
    if name not in SHARED_PASSWORD_DRIVERS or not others or args.password_stdin:
        return
    named = ", ".join(f"{o.name} ({o.ip})" for o in others)
    if _confirm(f"also try this password on: {named}?"):
        shared[name] = (password, {o.mac or "" for o in others})


def _warn_pin_replaced(item: Item) -> None:
    """A password typed for a router whose stored login is pinned to https, over a plain-http
    endpoint (``--refresh`` / ``--password-stdin`` with ``--host http://...``): the login that
    succeeds is stored with http, so the pin goes. Said before the password is sent."""
    stored = item.stored
    if stored is None or not stored.pinned_https or not item.endpoint.startswith("http://"):
        return
    print(
        f"{item.ip}: the login stored for this router is pinned to {stored.base_for(item.ip)}; "
        f"this one goes to {item.endpoint} over plain http, in the clear, and REPLACES the pin "
        "(later commands will send the stored password over http too)",
        file=sys.stderr,
    )


def _login(
    args: argparse.Namespace, item: Item, shared: Shared, others: list[Item]
) -> dict[str, Any]:
    """Log into one router and store the login. Returns its result row; raises on failure."""
    if not item.ip:
        raise _not_found(item)
    name = _choose_driver(args, item)
    cls = drivers.get(name)
    if not item.mac:
        raise _no_mac(item)
    user = _user_for(args, item, name)
    row: dict[str, Any] = {
        "host": item.ip,
        "mac": item.mac,
        "name": item.name,
        "driver": name,
        "user": user,
    }
    left = _stored_login_is_enough(args, item, name)
    if left:
        row.update(status=left, verified=left == "already-ok")
        return row
    _warn_pin_replaced(item)
    driver = _open(args, item, name)
    note = driver.preflight()
    if note:
        print(note, file=sys.stderr)
    password, typed = _authenticate(args, item, name, user, shared, driver)
    endpoint = _endpoint_of(item, driver)  # what accepted the password, before any later read
    if typed:
        _offer_sharing(args, name, password, others, shared)
    where, path, chosen = _learn(args, item, name, cls, user, password, driver, endpoint)
    if item.stale is not None:
        credentials.remove_stale(item.ip)
    row.update(status="stored", verified=True, stored_in=where, file=str(path), name=chosen)
    return row


def _own_macs(item: Item, info: Any) -> list[str]:
    """The MACs to store: the one ARP showed, then what the router reports of itself, minus any
    that another stored router owns (a device cannot claim another box's MAC by reporting it)."""
    macs = list(routers.macs_of([item.mac or "", *(info.macs if info else [])]))
    owned = {m for e in credentials.entries() if not e.has_mac(macs[0]) for m in e.macs}
    if any(m in owned for m in macs):
        print(
            f"{item.ip}: it reports a MAC that belongs to another stored router; not taken "
            "over (that router keeps its login)",
            file=sys.stderr,
        )
    return [m for m in macs if m not in owned]


def _endpoint_of(item: Item, driver: Any) -> tuple[str, int]:
    """(scheme, port) the login just succeeded on: what was asked, or the https the transport
    upgraded to on its own (a router that redirects http to https is an https router)."""
    chosen = urlsplit(_upgraded_base(item.endpoint, driver.transport))
    return chosen.scheme or "http", chosen.port or 0


def _chosen_name(args: argparse.Namespace, item: Item, info: Any, cls: Any) -> str:
    """--name, else the name it already has, else what netprint / the inventory call it, else
    its vendor and model, else its family's title; made unique among the stored routers."""
    stored = item.stored
    label = drivers.label_of(info.vendor, info.model) if info else ""
    # a name that is a MAC (an SSID or hostname a device made up) would be matched as a MAC
    # selector: it is never taken over from what a router or the inventory says
    wanted = next(
        (
            n
            for n in (
                args.name,
                stored.name if stored else "",
                item.router.name if item.router else "",
                label,
                cls.title,
            )
            if n and not is_mac(n)
        ),
        "",
    )
    return _free_name(wanted, item.mac or "")


def _is_access_point(cls: type[drivers.BaseDriver], driver: Any) -> bool:
    """Whether the device just logged into is no router (a repeater, a mesh node): its family
    says so, or the device does. It is never made the default router."""
    if cls.access_point:
        return True
    try:
        return bool(driver.is_access_point())
    except RouterCliError:
        return False


def _learn(
    args: argparse.Namespace,
    item: Item,
    name: str,
    cls: type[drivers.BaseDriver],
    user: str,
    password: str,
    driver: Any,
    endpoint: tuple[str, int],
) -> tuple[str, Any, str]:
    """After a working login: read the router's own identity, store the login under its MAC
    and teach the inventory. Returns (where the password went, the file, the name it has)."""
    info = None
    with contextlib.suppress(RouterCliError):
        info = driver.info()
    macs = _own_macs(item, info)
    mac = macs[0]
    access_point = _is_access_point(cls, driver)
    scheme, port = endpoint
    chosen = _chosen_name(args, item, info, cls)
    where, path = credentials.store(
        mac,
        name,
        user,
        password,
        name=chosen,
        macs=macs,
        prefer=args.store,
        # An access point / mesh node is never the router the other commands should talk to;
        # logging into everything makes the gateway the default, a named router becomes it.
        make_default=not args.no_default and not access_point and item.make_default,
        scheme=scheme,
        port=port,
        flow=driver.login_flow(),
        access_point=access_point,
    )
    with contextlib.suppress(sqlite3.Error, OSError, RouterCliError):
        routers.learn(
            mac,
            item.ip,
            driver=name,
            vendor=(info.vendor if info else "") or cls.vendor,
            model=(info.model if info else "") or item.model,
            firmware=info.firmware if info else "",
            macs=macs,
            name=args.name,
        )
    return where, path, chosen


# ── output ───────────────────────────────────────────────────────────────────
def _report(row: dict[str, Any]) -> None:
    host, name = row["host"], row["name"]
    status = row["status"]
    if status == "stored":
        where = row["stored_in"]
        storage = f"file ({row['file']}, mode 0600)" if where == "file" else f"{where} keyring"
        print(
            f"stored: logged in to {host} as {row['user']} "
            f"({name}, {row['driver']}); password stored in {storage}"
        )
    elif status == "already-ok":
        print(f"ok: {host} ({name}): the stored login still works; left as it is")
    elif status == "already-stored":
        print(
            f"skipped: {host} ({name}): login already stored; no login was sent "
            "(`--check` tests it, `--refresh` replaces it)"
        )
    elif status == "no-driver":
        print(
            f"skipped: {host} ({name}): no driver (netprint says: "
            f"{row.get('netprint') or 'unknown'}); see `router drivers`, else {ISSUES_URL}"
        )
    elif status == "absent":
        print(f"skipped: {name}: stored login, not on the LAN now; no login was sent")
    elif status == "failed":
        print(f"failed: {host or name} ({name}): {row.get('error') or 'login failed'}")


def _items_for(args: argparse.Namespace) -> tuple[list[Item], bool]:
    """(the routers to log into, whether exactly one was asked for)."""
    selector = C.selector_of(args)
    host = args.host or os.environ.get("ROUTER_CLI_HOST") or None
    if host:
        return [_raw_item(host, "--host" if args.host else "ROUTER_CLI_HOST", args.timeout)], True
    if selector:
        items = _selected_items(selector, args.timeout)
        return items, len(items) == 1
    items = [_item_of(c) for c in routers.candidates()]
    if not items:
        raise MissingTargetError(
            what="no router found on the LAN",
            why="nothing is stored, the inventory has no router-like device and the "
            "default gateway did not answer",
            how="run `router discover`, or name one: `router login --host 192.168.0.1`",
        )
    return items, False


def _one_router_only(args: argparse.Namespace, count: int) -> None:
    """--name and --password-stdin are for exactly one router."""
    for flag, given, why in (
        ("--name", args.name, "one name would go to every one of them"),
        ("--password-stdin", args.password_stdin, "one line of stdin is one password"),
    ):
        if given and count != 1:
            raise UsageError(
                what=f"{flag} with {count} routers",
                why=why,
                how=f"name the router: `router login <ip|mac|name> {flag}`",
            )


def _failed_row(item: Item, exc: RouterCliError) -> dict[str, Any]:
    return {
        "host": item.ip,
        "mac": item.mac,
        "name": item.name,
        "status": "failed",
        "error": exc.what,
    }


def _mesh_peers(args: argparse.Namespace, later: list[Item]) -> list[Item]:
    """The routers after this one that would be asked for a login of their own and share a
    mesh password: the ones a typed password may be offered to."""
    return [
        i
        for i in later
        if i.found
        and i.found[0] in SHARED_PASSWORD_DRIVERS
        and i.reachable
        and (not i.stored or args.refresh)
    ]


def _process(
    args: argparse.Namespace, items: list[Item], single: bool
) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    first_failure = EXIT_OK
    shared: Shared = {}
    for n, item in enumerate(items):
        item.make_default = single or item.gateway
        try:
            row = _process_one(args, item, single, shared, _mesh_peers(args, items[n + 1 :]))
            rows.append(row)
            if not args.json:
                _report(row)
        except NoTerminal:
            raise
        except RouterCliError as exc:
            if single:
                raise
            first_failure = first_failure or exc.exit_code
            rows.append(_failed_row(item, exc))
            print(exc.render(), file=sys.stderr)
            if not args.json:
                _report(rows[-1])
        finally:
            C.end_sessions()
    return rows, first_failure


def _process_one(
    args: argparse.Namespace, item: Item, single: bool, shared: Shared, others: list[Item]
) -> dict[str, Any]:
    if not item.ip and not single:
        return {"host": None, "mac": item.mac, "name": item.name, "status": "absent"}
    if not item.found and not single and not (item.stored and item.stored.driver):
        return _no_driver_row(item)
    return _login(args, item, shared, others)


SUMMARY_LABELS = (
    ("stored", "stored"),
    ("already working (checked)", "already-ok"),
    ("already stored (not tried)", "already-stored"),
    ("skipped (no driver)", "no-driver"),
    ("not on the LAN", "absent"),
    ("failed", "failed"),
)


def _row_label(row: dict[str, Any]) -> str:
    host, name = row.get("host"), str(row.get("name") or "")
    if host and name and name != host:
        return f"{name} ({host})"
    return name or str(host or row.get("mac") or "?")


def _status_count(rows: list[dict[str, Any]], status: str) -> int:
    return sum(1 for r in rows if r["status"] == status)


def _outcome_names(rows: list[dict[str, Any]], statuses: tuple[str, ...]) -> str:
    return ", ".join(_row_label(r) for r in rows if r["status"] in statuses)


def _print_summary(rows: list[dict[str, Any]]) -> None:
    parts = []
    for label, status in SUMMARY_LABELS:
        n = _status_count(rows, status)
        if n:
            parts.append(f"{n} {label}")
    print("\nsummary: " + ", ".join(parts) + ".")
    succeeded = _outcome_names(rows, ("stored", "already-ok"))
    if succeeded:
        print(f"succeeded: {succeeded}")
    failed = _outcome_names(rows, ("failed",))
    if failed:
        print(f"failed: {failed}")


def _print_outcome(rows: list[dict[str, Any]], single: bool) -> None:
    if not single:
        _print_summary(rows)
    if any(r["status"] in ("stored", "already-ok", "already-stored") for r in rows):
        print("next: `router doctor` checks everything; `router status` reads the router")


def run(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.name and is_mac(args.name):
        raise UsageError(
            what=f"--name {args.name!r} is a MAC address",
            why="a router named like a MAC would answer to that MAC as a selector",
            how="pick a name that is not a MAC",
        )
    items, single = _items_for(args)
    if args.list:
        return _list(args, items)
    _one_router_only(args, len(items))
    rows, first_failure = _process(args, items, single)
    if args.json:
        C.emit_json(rows[0] if single and len(rows) == 1 else {"routers": rows})
    else:
        _print_outcome(rows, single)
    return first_failure


def _no_driver_row(item: Item) -> dict[str, Any]:
    return {
        "host": item.ip,
        "mac": item.mac,
        "name": item.name,
        "status": "no-driver",
        "netprint": item.netprint or None,
    }


def _list_row(item: Item, state: str) -> dict[str, Any]:
    found = item.found
    return {
        "name": item.name,
        "mac": item.mac,
        "ip": item.ip or None,
        "driver": found[0] if found else (item.router.driver if item.router else ""),
        "model": found[1] if found else None,
        "netprint": item.netprint or None,
        "login": state,
        "found_by": item.host_from,
    }


def _list(args: argparse.Namespace, items: list[Item]) -> int:
    states = {(i.mac or i.ip): _state(i, args, check=args.check) for i in items}
    if args.json:
        C.emit_json({"routers": [_list_row(i, states[i.mac or i.ip]) for i in items]})
        return EXIT_OK
    print(C.table(["name", "mac", "address", "driver", "login"], _table(items, states)))
    print(f"\n{len(items)} router(s)")
    return EXIT_OK
