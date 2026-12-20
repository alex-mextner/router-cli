"""The one wording of an elapsed time: the biggest unit and the one under it, a zero one left
out; ``units=1`` keeps the biggest only (what the mesh table and its ages use)."""

from __future__ import annotations

import pytest

from router_cli.durations import human_duration


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "0 s"),
        (59, "59 s"),
        (60, "1 min"),
        (119, "1 min 59 s"),
        (260, "4 min 20 s"),
        (3599, "59 min 59 s"),
        (3600, "1 h"),
        (3630, "1 h"),  # the seconds under a whole hour are not worth a unit
        (3 * 3600 + 12 * 60, "3 h 12 min"),
        (86399, "23 h 59 min"),
        (86400, "1 d"),
        (86400 + 300, "1 d"),
        (2 * 86400 + 5 * 3600, "2 d 5 h"),
        (59.6, "1 min"),  # rounded, not cut: the readings are floats from clocks
    ],
)
def test_two_units(seconds: float, text: str) -> None:
    assert human_duration(seconds) == text


@pytest.mark.parametrize(
    ("seconds", "text"),
    [(5, "5 s"), (119, "1 min"), (7200, "2 h"), (90000, "1 d"), (6_134_400, "71 d")],
)
def test_one_unit(seconds: int, text: str) -> None:
    assert human_duration(seconds, units=1) == text
