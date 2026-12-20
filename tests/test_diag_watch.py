"""``router watch`` on a fake host: rounds, the log, announcements, the summary, Ctrl-C."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from diag_helpers import DHCP_SERVER, GATEWAY, IFACE, FakeSystem, at
from diag_host import FakeProbes, make_host

from router_cli._errors import MissingTargetError, UsageError
from router_cli.commands import watch
from router_cli.diagnostics import outages

TARGETS = [
    f"carrier:{IFACE}",
    f"gateway:{GATEWAY}",
    "internet:1.1.1.1",
    f"dhcp-server:{DHCP_SERVER}",
    f"dns:{GATEWAY}",
]


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "absent.sqlite3"))
    monkeypatch.setenv("ROUTER_CLI_DATA_DIR", str(tmp_path / "data"))


def go(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
    *,
    system: FakeSystem | None = None,
    probes: FakeProbes | None = None,
) -> tuple[int, str, list[str]]:
    notes: list[str] = []
    code = watch.execute(
        argv,
        system=system or make_host(),
        probes=(probes or FakeProbes()).bundle(),
        notify=notes.append,
    )
    return code, capsys.readouterr().out, notes


def log_lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


# ── rounds and the log ───────────────────────────────────────────────────────
def test_every_round_probes_every_target_and_logs_one_line_per_probe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    system = make_host()
    log = tmp_path / "w.jsonl"
    code, out, notes = go(
        ["--for", "20s", "--interval", "5", "--log", str(log)], capsys, system=system
    )
    assert code == 0
    lines = log_lines(log)
    assert len(lines) == 4 * len(
        TARGETS
    )  # rounds at 0, 5, 10, 15 s: the one at 20 s is past the end
    assert {line["target"] for line in lines} == set(TARGETS)
    assert all(set(line) == {"ts", "target", "ok", "rtt"} for line in lines)
    assert system.clock.sleeps == [5.0, 5.0, 5.0]
    assert "20 probes between" in out and "no outage in this run" in out
    assert any("watching 5 target(s)" in n and str(log) in n for n in notes)


def test_the_log_is_appended_to_by_every_run_and_its_history_feeds_the_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "w.jsonl"
    argv = ["--for", "10s", "--interval", "5", "--log", str(log), "--json"]
    go(argv, capsys)
    _, out, _ = go(argv, capsys)
    data = json.loads(out)
    assert data["samples"] == 2 * len(TARGETS)  # this run
    assert data["history"]["samples"] == 4 * len(TARGETS)  # both runs
    assert len(log_lines(log)) == 4 * len(TARGETS)


def test_no_log_writes_nothing_anywhere(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    go(["--for", "5s", "--no-log"], capsys)
    assert not (tmp_path / "data").exists()


# ── what it reports ──────────────────────────────────────────────────────────
def test_a_blackout_is_announced_and_its_common_cause_named(
    capsys: pytest.CaptureFixture[str],
) -> None:
    start = at(17, 21, 0)
    probes = FakeProbes(
        blackout=(
            start + timedelta(seconds=10),
            start + timedelta(seconds=20),
            {GATEWAY, "1.1.1.1"},
        )
    )
    code, out, notes = go(["--for", "40s", "--interval", "5", "--no-log"], capsys, probes=probes)
    assert code == 0
    assert any(n.startswith("21:00:10 DOWN") and f"gateway:{GATEWAY}" in n for n in notes)
    assert any(n.startswith("21:00:20 UP") and "after 10 s" in n for n in notes)
    assert f"gateway:{GATEWAY}, internet:1.1.1.1" in out
    assert "together: likely the gateway stopped answering" in out


def test_a_carrier_loss_is_announced_at_the_first_failed_read_a_gateway_needs_two() -> None:
    notes: list[str] = []
    announcer = watch.Announcer(notes.append)
    t = at(17, 3, 0)
    announcer.see(outages.Sample(t, "carrier:eth0", False, None, "carrier False"))
    announcer.see(outages.Sample(t, "gateway:192.0.2.1", False, None, "timeout"))
    assert len(notes) == 1 and "DOWN  carrier:eth0" in notes[0]
    announcer.see(
        outages.Sample(t + timedelta(seconds=5), "gateway:192.0.2.1", False, None, "timeout")
    )
    assert len(notes) == 2 and "03:00:00 DOWN  gateway:192.0.2.1 (timeout)" in notes[1]
    announcer.see(outages.Sample(t + timedelta(seconds=9), "gateway:192.0.2.1", True, 1.0))
    assert notes[-1].endswith("UP    gateway:192.0.2.1 after 9 s")


def test_a_dead_nic_is_the_carrier_target_failing(capsys: pytest.CaptureFixture[str]) -> None:
    system = make_host(carrier=False)
    _, out, notes = go(["--for", "10s", "--interval", "5", "--no-log"], capsys, system=system)
    assert any("DOWN  carrier:eth0" in n for n in notes)
    assert "carrier:eth0" in out


def test_ctrl_c_ends_the_watch_with_the_summary_of_what_was_collected(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    system = make_host()
    real_sleep = system.sleep

    def interrupt_on_second(seconds: float) -> None:
        real_sleep(seconds)
        if len(system.clock.sleeps) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(system, "sleep", interrupt_on_second)
    code, out, notes = go(["--for", "10m", "--no-log"], capsys, system=system)
    assert code == 0
    assert "interrupted" in notes[-1]
    assert "10 probes between" in out  # two rounds were done


# ── --summarize ──────────────────────────────────────────────────────────────
def test_summarize_reads_a_log_and_probes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "old.jsonl"
    t = at(16, 3, 0, 9)
    samples = [
        outages.Sample(t + timedelta(seconds=5 * i), "gateway:192.0.2.1", i not in (2, 3), 1.0)
        for i in range(6)
    ]
    log.write_text("".join(outages.encode(s) + "\n" for s in samples) + "garbage\n")
    system, probes = make_host(), FakeProbes()
    code, out, _ = go(["--summarize", str(log), "--json"], capsys, system=system, probes=probes)
    data = json.loads(out)
    assert code == 0
    assert (system.commands, probes.calls) == ([], [])  # not one command, not one probe
    assert data["samples"] == 6 and data["skipped_lines"] == 1
    assert data["outages"][0]["target"] == "gateway:192.0.2.1"
    assert data["outages"][0]["duration_s"] == 10.0


def test_summarize_a_missing_log_is_exit_five_material(tmp_path: Path) -> None:
    with pytest.raises(MissingTargetError):
        watch.execute(
            ["--summarize", str(tmp_path / "nope.jsonl")],
            system=make_host(),
            probes=FakeProbes().bundle(),
            notify=print,
        )


# ── arguments ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "argv",
    [
        ["--interval", "0.2"],
        ["--interval", "nan"],
        ["--for", "0s"],
        ["--for", "48h"],
        ["--for", "soon"],
        ["--target", "nope"],
    ],
)
def test_bad_arguments_are_usage_errors(argv: list[str]) -> None:
    with pytest.raises(UsageError):
        watch.execute(argv, system=make_host(), probes=FakeProbes().bundle(), notify=print)


def test_a_log_that_cannot_be_written_is_a_usage_error_not_a_traceback(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(UsageError, match="cannot write the log"):
        watch.execute(
            ["--for", "5s", "--log", str(blocker / "w.jsonl")],
            system=make_host(),
            probes=FakeProbes().bundle(),
            notify=print,
        )
