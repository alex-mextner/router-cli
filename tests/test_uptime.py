"""When a router booted and whether it restarted: the arithmetic, the readings the inventory
keeps, and `router uptime` — including a synthetic series with a nightly restart."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from helpers import creds
from huawei_fakes import HuaweiFake, fixture

from router_cli import cli
from router_cli._errors import RouterError
from router_cli.commands import _common
from router_cli.drivers.base import BaseDriver
from router_cli.drivers.huawei_hg8xxx import HuaweiHG8xxx
from router_cli.inventory import Inventory
from router_cli.uptime import Reading, boots, clock, daily_time

NIGHT = datetime(2026, 12, 15, 3, 0, 7, tzinfo=UTC)  # when the router restarted


def reading(at: datetime, booted: datetime) -> Reading:
    """What a router booted at ``booted`` says when it is asked at ``at``."""
    return Reading(at, int((at - booted).total_seconds()))


def hourly(booted: datetime, first: datetime, count: int) -> list[Reading]:
    return [reading(first + timedelta(hours=i), booted) for i in range(count)]


# ── the arithmetic ───────────────────────────────────────────────────────────
def test_readings_of_one_boot_are_one_boot() -> None:
    readings = hourly(NIGHT, NIGHT + timedelta(hours=1), 6)
    (boot,) = boots(readings)
    assert boot.readings == 6 and boot.after is None
    assert boot.booted_at == NIGHT  # the boot time, to the second, from the very first reading
    assert (boot.first_seen, boot.last_seen) == (readings[0].taken_at, readings[-1].taken_at)


def test_a_restart_at_night_shows_in_the_next_reading() -> None:
    first_boot = NIGHT - timedelta(days=30)
    before = hourly(first_boot, NIGHT - timedelta(hours=3), 3)  # 00:00, 01:00, 02:00
    after = hourly(NIGHT, NIGHT + timedelta(hours=1), 3)  # 04:00 (the 03:00 poll was missed)
    old, new = boots(before + after)
    assert old.booted_at == first_boot and old.after is None
    assert new.booted_at == NIGHT
    assert new.after == before[-1].taken_at  # the restart happened after the 02:00 reading ...
    assert new.first_seen == after[0].taken_at  # ... and before the 04:00 one


def test_a_restart_is_found_even_when_the_uptime_grew_between_the_readings() -> None:
    """Up 1 h at 02:00, up 2.5 h at 05:00: the counter went UP, but it should have read 4 h."""
    booted = datetime(2026, 12, 15, 1, 0, tzinfo=UTC)
    early = reading(datetime(2026, 12, 15, 2, 0, tzinfo=UTC), booted)
    later = Reading(datetime(2026, 12, 15, 5, 0, tzinfo=UTC), 9000)
    assert early.uptime_s < later.uptime_s
    assert len(boots([early, later])) == 2


def test_jitter_and_clock_drift_are_not_restarts() -> None:
    booted = NIGHT - timedelta(days=10)
    start = NIGHT
    base = int((start - booted).total_seconds())
    jitter = [
        Reading(start, base),
        Reading(start + timedelta(hours=1), base + 3600 + 40),
        Reading(start + timedelta(hours=2), base + 7200 - 40),
    ]  # forty seconds early or late: far more than a request's latency or a rounded counter
    assert len(boots(jitter)) == 1
    # the router's clock runs 0.1% slow: three days later it is 259 s behind ours
    gap = timedelta(days=3)
    slow = [jitter[0], Reading(start + gap, jitter[0].uptime_s + int(gap.total_seconds() * 0.999))]
    assert len(boots(slow)) == 1
    # ... but ten minutes in an hour is a restart
    assert (
        len(boots([jitter[0], Reading(start + timedelta(hours=1), jitter[0].uptime_s + 3000)])) == 2
    )


def test_readings_in_any_order_and_nothing_at_all() -> None:
    readings = hourly(NIGHT, NIGHT + timedelta(hours=1), 4)
    assert boots(reversed(readings)) == boots(readings)
    assert boots([]) == []


def test_three_nights_make_a_daily_pattern() -> None:
    readings: list[Reading] = []
    for day in range(3):
        booted = NIGHT + timedelta(days=day, seconds=2 * day)  # 03:00:07, :09, :11
        readings += hourly(booted, booted + timedelta(hours=1), 20)
    seen = boots(readings)
    assert len(seen) == 3 and [b.after is not None for b in seen] == [False, True, True]
    found = daily_time([b.booted_at for b in seen], UTC)
    assert found is not None and (found.hour, found.minute) == (3, 0)


@pytest.mark.parametrize(
    ("moments", "expected"),
    [
        # not enough days: two nights, or three boots in one day
        ([NIGHT, NIGHT + timedelta(days=1)], None),
        ([NIGHT, NIGHT + timedelta(minutes=2), NIGHT + timedelta(minutes=4)], None),
        # three days but one of them an hour off: no schedule
        ([NIGHT, NIGHT + timedelta(days=1, hours=1), NIGHT + timedelta(days=2)], None),
        # across midnight: 23:58, 00:01 and 23:59 on three different days
        (
            [
                datetime(2026, 12, 15, 23, 58, tzinfo=UTC),
                datetime(2026, 12, 17, 0, 1, tzinfo=UTC),
                datetime(2026, 12, 18, 23, 59, tzinfo=UTC),
            ],
            (23, 59),
        ),
    ],
)
def test_the_daily_pattern_needs_three_days_within_ten_minutes(
    moments: list[datetime], expected: tuple[int, int] | None
) -> None:
    found = daily_time(moments, UTC)
    assert (found and (found.hour, found.minute)) == expected


def test_the_pattern_is_a_time_of_the_local_day() -> None:
    nights = [NIGHT + timedelta(days=d) for d in range(3)]
    found = daily_time(nights, timezone(timedelta(hours=2)))
    assert found is not None and (found.hour, found.minute) == (5, 0)  # 03:00 UTC is 05:00 +02:00


def test_clock_text() -> None:
    assert clock(NIGHT, timezone(timedelta(hours=2))) == "2026-12-15 05:00:07 +0200"


# ── what the inventory keeps ─────────────────────────────────────────────────
def test_the_inventory_keeps_readings_per_host_and_driver_in_order(tmp_path: Path) -> None:
    with Inventory(tmp_path / "inv.sqlite3") as inv:
        inv.record_uptime("192.168.0.1", "huawei_hg8xxx", 7200, at="2026-12-15T05:00:00+00:00")
        inv.record_uptime("192.168.0.1", "huawei_hg8xxx", 3600, at="2026-12-15T04:00:00+00:00")
        inv.record_uptime("192.168.0.20", "huawei_hg8xxx", 99, at="2026-12-15T04:30:00+00:00")
        inv.record_uptime("192.168.0.1", "huawei_hg8xxx", 3601, at="2026-12-15T04:00:00+00:00")
        inv.record_uptime("192.168.0.1", "openwrt", 10, at="2026-12-15T04:00:00+00:00")
        got = inv.uptime_readings("192.168.0.1", "huawei_hg8xxx")
        assert [(r.taken_at.hour, r.uptime_s) for r in got] == [(4, 3601), (5, 7200)]
        assert inv.uptime_readings("192.168.0.1", "huawei_hg8xxx", NIGHT + timedelta(hours=1)) == [
            got[1]
        ]
        assert [r.uptime_s for r in inv.uptime_readings("192.168.0.1", "openwrt")] == [10]
        assert inv.uptime_readings("192.168.0.99", "huawei_hg8xxx") == []


def test_old_readings_are_dropped_after_a_year_and_a_bit(tmp_path: Path) -> None:
    with Inventory(tmp_path / "inv.sqlite3") as inv:
        inv.record_uptime("192.168.0.1", "huawei_hg8xxx", 1, at="2025-01-01T00:00:00+00:00")
        inv.record_uptime("192.168.0.1", "huawei_hg8xxx", 2, at="2026-12-15T00:00:00+00:00")
        assert [r.uptime_s for r in inv.uptime_readings("192.168.0.1", "huawei_hg8xxx")] == [2]


# ── through the CLI, on a synthetic Huawei ───────────────────────────────────
DEVICE_PAGE = "/html/ssmp/deviceinfo/deviceinfo.asp"


@pytest.fixture
def local_utc() -> Iterator[None]:
    """The pattern is a time of the LOCAL day: pin the zone the tests assume."""
    import os

    if not hasattr(time, "tzset"):
        pytest.skip("no tzset on this platform")
    before = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    time.tzset()
    yield
    if before is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = before
    time.tzset()


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, local_utc: None) -> HuaweiFake:
    fake = HuaweiFake()
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inv.sqlite3"))

    def open_driver(args: Any) -> BaseDriver:
        return _common.track(HuaweiHG8xxx(fake, creds("root", "secret")), args)

    monkeypatch.setattr(_common, "open_driver", open_driver)
    return fake


def up_for(fake: HuaweiFake, seconds: int) -> None:
    page = fixture("deviceinfo.asp")
    assert "dev_uptime = '93784'" in page
    fake.overrides[DEVICE_PAGE] = page.replace("'93784'", f"'{seconds}'")


def test_uptime_says_when_the_router_booted(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["uptime", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["host"], data["driver"], data["uptime_s"]) == (
        "192.168.0.1",
        "huawei_hg8xxx",
        93784,
    )
    taken = datetime.fromisoformat(data["taken_at"])
    assert datetime.fromisoformat(data["booted_at"]) == taken - timedelta(seconds=93784)
    assert data["uptime_text"] == "1 days 02h:03m:04s" and data["recorded"] is False
    assert data["history"]["readings"] == 1 and data["history"]["restarts"] == 1
    assert gateway.logins == 1 and gateway.logouts == 1  # the session was closed
    with Inventory() as inv:  # looking is not recording
        assert inv.uptime_readings("192.168.0.1", "huawei_hg8xxx") == []

    assert cli.main(["uptime"]) == 0
    text = capsys.readouterr().out
    assert text.startswith(
        "192.168.0.1  (huawei_hg8xxx)\nuptime     1 days 02h:03m:04s\nbooted     "
    )
    assert "(1 d 2 h ago)" in text and "no earlier readings" in text


def test_record_keeps_the_reading_and_the_restarts_of_three_nights_make_a_pattern(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    now = datetime.now(UTC)
    last_boot = now.replace(hour=3, minute=0, second=7, microsecond=0)
    if last_boot > now:
        last_boot -= timedelta(days=1)
    with Inventory() as inv:  # two earlier nights, an hourly poll each, as the timer leaves them
        for night in (2, 1):
            booted = last_boot - timedelta(days=night)
            for r in hourly(booted, booted + timedelta(hours=1), 5):
                inv.record_uptime(
                    "192.168.0.1", "huawei_hg8xxx", r.uptime_s, at=r.taken_at.isoformat()
                )
    up_for(gateway, int((now - last_boot).total_seconds()))

    assert cli.main(["uptime", "--json", "--record"]) == 0
    data = json.loads(capsys.readouterr().out)
    history = data["history"]
    assert data["recorded"] is True and history["readings"] == 11
    assert history["restarts"] == 3 and history["daily_at"] == "03:00"
    assert [b["after"] is None for b in history["boots"]] == [True, False, False]
    with Inventory() as inv:
        assert len(inv.uptime_readings("192.168.0.1", "huawei_hg8xxx")) == 11

    assert cli.main(["uptime", "--days", "1"]) == 0
    text = capsys.readouterr().out
    assert "different days" not in text  # one night is not a schedule
    assert cli.main(["uptime"]) == 0
    text = capsys.readouterr().out
    assert (
        "3 boot(s)" in text and "pattern    the boots fall around 03:00 on 3 different days" in text
    )


def test_an_hourly_inventory_poll_records_the_reading(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["inventory", "update", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["uptime_s"] == 93784
    with Inventory() as inv:
        (kept,) = inv.uptime_readings("192.168.0.1", "huawei_hg8xxx")
    assert kept.uptime_s == 93784
    assert gateway.logins == 1  # the uptime came with the poll's own session


def test_a_poll_does_not_fail_when_the_router_gives_no_uptime(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides[DEVICE_PAGE] = fixture("deviceinfo.asp").replace(
        "var dev_uptime", "var other"
    )
    assert cli.main(["inventory", "update", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["uptime_s"] is None
    with Inventory() as inv:
        assert inv.uptime_readings("192.168.0.1", "huawei_hg8xxx") == [] and inv.poll_count() == 1


def test_a_poll_survives_an_uptime_read_that_fails(
    gateway: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(self: HuaweiHG8xxx) -> int | None:
        raise RouterError(what="the device page answered HTTP 500", why="", how="")

    monkeypatch.setattr(HuaweiHG8xxx, "uptime_s", broken)
    assert cli.main(["inventory", "update", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["uptime_s"] is None
    with Inventory() as inv:
        assert inv.poll_count() == 1 and inv.uptime_readings("192.168.0.1", "huawei_hg8xxx") == []


def test_no_uptime_figure_is_a_router_error_not_a_zero(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    gateway.overrides[DEVICE_PAGE] = fixture("deviceinfo.asp").replace(
        "var dev_uptime", "var other"
    )
    assert cli.main(["uptime"]) == 10
    err = capsys.readouterr().err
    assert "did not report its uptime" in err and "router status --json" in err


def test_a_driver_without_status_has_no_uptime(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class NoStatus(BaseDriver):
        name = "nostatus"

    monkeypatch.setattr(
        _common, "open_driver", lambda args: _common.track(NoStatus(HuaweiFake()), args)
    )
    assert cli.main(["uptime"]) == 6
    assert "does not support status" in capsys.readouterr().err


def test_days_must_be_a_sensible_window(
    gateway: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    for bad in ("0", "-1", "401"):
        assert cli.main(["uptime", "--days", bad]) == 2
    assert gateway.logins == 0  # refused before the router was asked
    capsys.readouterr()
