"""durations — a span of time as people read it: one wording for every command.

``human_duration(11520)`` is ``3 h 12 min``. ``models.format_uptime`` is the only other
wording: the Ubee's own uptime text, kept as ``Status.uptime_text`` for every driver.
"""

from __future__ import annotations

_UNITS = (("d", 86400), ("h", 3600), ("min", 60), ("s", 1))


def human_duration(seconds: float, units: int = 2) -> str:
    """``59 s``, ``4 min 20 s``, ``3 h 12 min``, ``2 d 5 h``: the biggest unit and the one
    under it, a zero one left out. ``units=1`` keeps the biggest only (``3 h``)."""
    total = round(seconds)
    if total < 60:
        return f"{total} s"
    first = next(i for i, (_, size) in enumerate(_UNITS) if total >= size)
    parts: list[str] = []
    for name, size in _UNITS[first : first + units]:
        count, total = divmod(total, size)
        if count:
            parts.append(f"{count} {name}")
    return " ".join(parts)
