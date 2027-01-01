"""dmz — expose one LAN host to the internet (or nobody)."""

from __future__ import annotations

from . import _area

NAME = "dmz"
SUMMARY = "show DMZ settings or set the supported router's DMZ host"
_run = _area.make(
    NAME,
    SUMMARY,
    _area.fixed("dmz"),
    epilog="Use `router dmz list` to read configured entries. On Huawei this command is read-only.",
)


def run(argv: list[str]) -> int:
    return _run(["show", *argv[1:]] if argv[:1] == ["list"] else argv)
