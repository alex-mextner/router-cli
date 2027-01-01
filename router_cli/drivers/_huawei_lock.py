"""Serialize Huawei login attempts using the same local router-cli configuration.

Huawei's lockout check and login are separate HTTP requests. Two local commands must not
both spend the same remaining attempt. Other machines and browser sessions are not locked.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager

from .._errors import NotLoggedInError, RouterError
from ..config import config_dir


def _lock(fd: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextmanager
def login_guard() -> Iterator[None]:
    directory = config_dir()
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = (directory / ".huawei-login.lock").open("a+b")
    except OSError as exc:
        raise RouterError(
            what="cannot open the Huawei login lock",
            why="the router-cli configuration directory is not writable",
            how="check the permissions on the router-cli configuration directory",
        ) from exc
    with lock:
        try:
            _lock(lock.fileno())
        except OSError as exc:
            raise NotLoggedInError(
                what="another local command is signing in to a Huawei gateway",
                why="a second login could spend the same remaining attempt",
                how="wait for the other command to finish before retrying",
            ) from exc
        yield
