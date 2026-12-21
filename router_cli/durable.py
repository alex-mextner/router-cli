"""durable — make an atomic replace survive a crash.

``os.replace`` swaps a file in atomically, but the new bytes may still sit in the page cache:
a power cut or kernel panic can leave the replaced name pointing at an empty file. For
``credentials.json`` that loses every stored password. The fix is the usual three steps:
flush and fsync the temp file BEFORE the rename, fsync the directory AFTER it so the rename
itself is on disk. ``credentials.save_file`` and the address cache both write this way.
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path
from typing import IO


def sync(handle: IO[str]) -> None:
    """Flush ``handle`` and fsync its file (call before closing it, before the rename)."""
    handle.flush()
    os.fsync(handle.fileno())


def replace(tmp: str | Path, dest: str | Path) -> None:
    """``os.replace(tmp, dest)``, then fsync the directory that now holds ``dest``."""
    os.replace(tmp, dest)
    if sys.platform == "win32":  # a directory cannot be opened for fsync there
        return
    # best effort: some filesystems refuse a directory fsync, and the data is already safe
    with contextlib.suppress(OSError):
        fd = os.open(Path(dest).parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
