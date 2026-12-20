"""asuswrt_values — how the ASUSWRT firmware prints values: numbers, byte-escaped strings,
MACs and addresses, uptime and firmware strings. Pure functions, no I/O; used by ``asuswrt``,
``asuswrt_login`` and ``asuswrt_dhcp``."""

from __future__ import annotations

import re
from typing import Any

from ..models import is_ipv4, is_mac, normalize_mac

_UPTIME_RE = re.compile(r"\((\d+)\s*secs?\s*since boot\)")


def as_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# The firmware prints special bytes as ``&#<decimal byte>`` with NO semicolon and no padding:
# 32..99 take two digits, 100..255 three, so ``&#392G`` is ``'`` then ``2G``. A generic HTML
# unescape would read ``&#6002`` (``<`` then ``02:``) or ``&#392`` as one number, and it would
# decode a literal ``&amp`` (sent as ``&#38amp``) a second time: no named entities are decoded.
_ESCAPE_RUN_RE = re.compile(r"(?:&#(?:1\d\d|2[0-4]\d|25[0-5]|[3-9]\d))+")
_ESCAPE_CODE_RE = re.compile(r"&#(\d+)")


def decode(value: str) -> str:
    """An nvram string as the firmware prints it. A run of byte escapes is decoded as UTF-8
    (``Caf&#195&#169`` is ``Café``)."""

    def run(match: re.Match[str]) -> str:
        codes = bytes(int(c) for c in _ESCAPE_CODE_RE.findall(match.group(0)))
        return codes.decode("utf-8", errors="replace")

    return _ESCAPE_RUN_RE.sub(run, value)


def clean_text(value: Any) -> str:
    return decode(value).strip() if isinstance(value, str) else ""


def ipv4_or_none(value: str) -> str | None:
    """A client address the router reports, kept only when it is an IPv4 literal: the
    inventory and the scanner would resolve any other string as a host name."""
    return value if is_ipv4(value) else None


def mac_or_none(value: str) -> str | None:
    if not value or not is_mac(value):
        return None
    mac = normalize_mac(value)
    return None if mac == "00:00:00:00:00:00" else mac


def firmware_version(facts: dict[str, str]) -> str:
    """The version the UI shows: ``<firmver>.<buildno>_<extendno>``."""
    version = ".".join(p for p in (facts.get("firmver"), facts.get("buildno")) if p)
    ext = facts.get("extendno", "")
    return f"{version}_{ext}" if version and ext else version


def uptime_of(facts: dict[str, Any]) -> int | None:
    found = _UPTIME_RE.search(str(facts.get("uptime", "")))
    seconds = int(found.group(1)) if found else 0
    # zero or more than a decade is a router that does not know, not a reading
    return seconds if 0 < seconds < 10 * 365 * 86400 else None


def connected_seconds(text: str) -> int | None:
    """``wlConnectTime`` as ``HH:MM:SS`` (or ``D:HH:MM:SS``) in seconds."""
    parts = [as_int(p) for p in text.split(":")] if text else []
    if not parts or len(parts) > 4:
        return None
    seconds = 0
    for part, weight in zip(parts, [86400, 3600, 60, 1][-len(parts) :], strict=True):
        if part is None:
            return None
        seconds += part * weight
    return seconds
