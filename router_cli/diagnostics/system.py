"""system — the host as diagnostics sees it: commands, files and the clock.

Every call into the operating system that diagnostics makes goes through a :class:`System`,
so tests hand in a fake host instead of a machine. :class:`RealSystem` is the one that
shells out; a missing program is exit code 127, a timeout 124, never an exception.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    """What a command printed. ``rc`` 127: not installed; 124: timed out; 126: not runnable."""

    rc: int
    out: str
    err: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0


class System(Protocol):
    def now(self) -> datetime: ...

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def read_text(self, path: str) -> str | None: ...

    def exists(self, path: str) -> bool: ...

    def run(self, argv: Sequence[str], timeout: float = 10.0) -> CommandResult: ...


def _text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


class RealSystem:
    """The machine router-cli runs on."""

    def now(self) -> datetime:
        return datetime.now().astimezone()

    def monotonic(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def read_text(self, path: str) -> str | None:
        try:
            return Path(path).read_text("utf-8", errors="replace")
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        return Path(path).exists()

    def run(self, argv: Sequence[str], timeout: float = 10.0) -> CommandResult:
        try:
            done = subprocess.run(
                list(argv),
                capture_output=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            return CommandResult(127, "", f"{argv[0]}: not found")
        except subprocess.TimeoutExpired as exc:
            return CommandResult(124, _text(exc.stdout), f"{argv[0]}: timed out after {timeout:g}s")
        except OSError as exc:
            return CommandResult(126, "", f"{argv[0]}: {exc}")
        return CommandResult(done.returncode, _text(done.stdout), _text(done.stderr))
