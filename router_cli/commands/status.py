"""status — model, firmware, uptime and WAN; a DOCSIS summary on cable gateways, the optical
link on fibre ones."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from typing import Any

from .. import drivers
from ..drivers.base import Capability
from ..models import DocsisSummary, Status
from ..uptime import clock
from . import _common as C

NAME = "status"
SUMMARY = "model, firmware, uptime, WAN, DOCSIS or optical link summary"

EPILOG = """\
--json prints the same on every driver: router {driver, host, model, vendor, firmware,
hardware, serial, macs}, uptime_s (whole seconds since the router booted, null when it does not
say), uptime_text, wan, docsis, lan_ip and extra (what only some routers have: a Huawei ONT's
optical link and WAN connections under extra.optical and extra.wan_connections, plus
extra.unavailable naming any section its pages would not give). `router uptime` adds the
boot time and the restarts seen in earlier readings.

exit codes: 0 shown, 8 not logged in, 10 the driver named for the
host is not the one that answers."""


def _optical_line(optical: dict[str, Any]) -> str:
    parts = [f"link {optical['link']}"] if optical.get("link") else []
    for key, label, unit in (("rx_dbm", "rx", " dBm"), ("tx_dbm", "tx", " dBm")):
        if optical.get(key) is not None:
            parts.append(f"{label} {optical[key]:g}{unit}")
    if optical.get("temperature_c") is not None:
        parts.append(f"{optical['temperature_c']:g} °C")
    return ", ".join(parts) or "-"


def _print_fibre(status: Status) -> None:
    """The extras a fibre gateway reports: connections, optical link, sections it would not give."""
    for conn in status.extra.get("wan_connections", []):
        state = conn.get("status") or "?"
        print(
            f"connection {conn.get('name') or '-'}: {state}"
            + (f"  {conn['ip']}" if conn.get("ip") else "")
        )
    if status.extra.get("optical"):
        print(f"optical    {_optical_line(status.extra['optical'])}")
    for note in status.extra.get("unavailable", []):
        print(f"missing    {note}")


def _since(seconds: int) -> str:
    booted = datetime.now(UTC) - timedelta(seconds=seconds)
    return f"  (since {clock(booted)})"


def _print_docsis(d: DocsisSummary) -> None:
    print(f"docsis     {d.mode or '-'}, network access {d.network_access or '-'}")
    print(
        f"channels   down {d.downstream_locked}/{d.downstream_total} locked, "
        f"up {d.upstream_locked}/{d.upstream_total} locked"
    )
    if d.downstream_power_dbmv:
        lo, hi = d.downstream_power_dbmv
        print(f"ds power   {lo:.1f} .. {hi:.1f} dBmV", end="")
        if d.downstream_snr_db:
            print(f", SNR {d.downstream_snr_db[0]:.1f} .. {d.downstream_snr_db[1]:.1f} dB", end="")
        print()
    if d.upstream_power_dbmv:
        print(f"us power   {d.upstream_power_dbmv[0]:.1f} .. {d.upstream_power_dbmv[1]:.1f} dBmV")
    pending = [
        k
        for k, v in d.provisioning.items()
        if v and v.lower() not in ("completed", "enabled", "enabled / bpi+")
    ]
    print(f"provision  {'all steps completed' if not pending else 'check: ' + ', '.join(pending)}")


def _print_status(driver_name: str, status: Status) -> None:
    r = status.router
    print(f"router     {drivers.label_of(r.vendor, r.model)}  ({driver_name} @ {r.host})")
    if r.firmware:
        print(f"firmware   {r.firmware}" + (f"  (hardware {r.hardware})" if r.hardware else ""))
    if r.macs:
        # the router's own MACs, LAN/bridge first: what `router login` and the address cache
        # recognise it by, wherever its address moves
        print(f"mac        {', '.join(r.macs)}")
    if status.uptime_text:
        since = _since(status.uptime_s) if status.uptime_s is not None else ""
        print(f"uptime     {status.uptime_text}{since}")
    if status.lan_ip:
        print(f"lan        {status.lan_ip}")
    if status.wan:
        w = status.wan
        print(f"wan        {w.ipv4 or '-'}/{w.netmask or '-'} via {w.gateway or '-'}")
        if w.dns:
            print(f"dns        {', '.join(w.dns)}")
    _print_fibre(status)
    if status.docsis:
        _print_docsis(status.docsis)


def run(argv: list[str]) -> int:
    p = C.parser(NAME, SUMMARY, epilog=C.driver_epilog(EPILOG))
    C.add_router_args(p, positional=True, all_=True)
    args = p.parse_args(argv)
    return C.for_each_router(args, _one) if args.all else _one(args)


def _one(args: argparse.Namespace) -> int:
    driver = C.open_driver(args)
    driver.require(Capability.STATUS)
    status = driver.status()
    if args.json:
        C.emit_json(status)
    else:
        _print_status(driver.name, status)
    return 0
