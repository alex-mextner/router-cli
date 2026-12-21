"""password — change the router's admin password (prompted, never on the command line).

After a successful change the password stored by `router login` is updated too, so the
driver's automatic re-login keeps working.
"""

from __future__ import annotations

import getpass
import sys

from .. import credentials
from .._errors import UsageError
from ..drivers.base import Capability
from . import _common as C

NAME = "password"
SUMMARY = "change the admin password (prompts; needs --yes)"


def _read(prompt: str, from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return getpass.getpass(prompt)


def _stale_note(why: str, router: str) -> None:
    print(
        f"router: the router's password changed, but the stored one was NOT updated: {why}. "
        f"Run `router login {router} --refresh` with the new password before the next command.",
        file=sys.stderr,
    )


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, C.driver_epilog())
    p.add_argument(
        "--password-stdin",
        action="store_true",
        help="read old and new password as two lines from stdin",
    )
    C.add_router_args(p)
    C.add_write_args(p)
    args = p.parse_args(argv)
    driver = C.open_driver(args)
    driver.require(Capability.PASSWORD, "changing the admin password")
    saved = C.resolve_target(args).entry
    user = C.resolve_user(args, saved, driver.name)
    old = _read(f"current password for {user}: ", args.password_stdin)
    new = _read("new password: ", args.password_stdin)
    if not args.password_stdin and getpass.getpass("new password again: ") != new:
        raise UsageError(what="the two new passwords differ", why="", how="try again")
    if not new:
        raise UsageError(what="empty new password", why="", how="")
    plan = driver.plan_password(user, old, new)

    def stored_in() -> str | None:
        """Where the stored password lives: the file when the entry holds it, else the keyring
        when its item exists. Either one must follow the change, or the next handout sends
        the old password (a lockout attempt on a router that counts them)."""
        if saved is None:
            return None
        if saved.password:
            return "file"
        item = credentials.key_for(driver.name, saved.mac, user)
        return "keyring" if credentials.keyring_get(item) else None

    def after() -> object:
        """Runs once the router has the new password: say so if the stored one could not follow."""
        prefer = stored_in()
        if saved is None:
            return {"stored_password_updated": False}
        if prefer is None:
            _stale_note(
                "no stored password was found to update (is the keyring locked?)", saved.mac
            )
            return {"stored_password_updated": False}
        try:
            credentials.store(
                saved.mac,
                driver.name,
                user,
                new,
                name=saved.name,
                macs=saved.macs,
                scheme=saved.scheme,
                port=saved.port,
                prefer=prefer,
                make_default=False,
            )
        except (UsageError, OSError) as exc:  # the router's password HAS changed
            reason = f"{exc.what}: {exc.why}" if isinstance(exc, UsageError) else str(exc)
            _stale_note(f"could not write the {prefer} ({reason})", saved.mac)
            return {"stored_password_updated": False}
        return {"stored_password_updated": True}

    return C.run_plan(driver, plan, args, after=after)
