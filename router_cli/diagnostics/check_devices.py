"""check_devices — what a device says about itself, set against what this host saw.

Only runs on the reports the adapter got with a stored credential (:mod:`.devices`); without
credentials there are none and nothing here fires.

- ``device.reboot-matches-link-drop``  the device booted inside one of this host's carrier
                                       losses: the drop WAS the device restarting (CONFIRMED)
- ``device.recent-reboot``             it booted in the last 24 h, matching no drop
- ``wan.down``                         the gateway says its internet connection is not up
- ``optics.link-down`` / ``optics.weak-signal`` / ``optics.overload``   the GPON light level
- ``dhcp.gateway-also-serves``         the gateway's own DHCP server is ON although the lease
                                       of this host comes from another server
- ``device.readout``                   (info) the lot, one line per device
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from ..durations import human_duration
from . import link
from .check_link import episode_text
from .devices import DeviceReport, Optics, Radio
from .facts import Facts, clock, day_clock
from .findings import Evidence, Finding, evidence_at, iso

BOOT_EARLY = timedelta(seconds=60)  # the uptime counter starts a little after the drop began
BOOT_LATE = timedelta(seconds=240)  # ... and a slow device a few minutes after it ended
RECENT_BOOT = timedelta(hours=24)
WEAK_RX_DBM = -27.0  # GPON class B+/C+ receivers give up around -28 dBm
OVERLOAD_RX_DBM = -8.0
DOWN_WORDS = ("down", "los", "offline", "fail", "disconnect", "unplug")
WAN_UP_WORDS = ("connected", "up", "online")


def check_devices(facts: Facts, devices: Sequence[DeviceReport]) -> list[Finding]:
    findings: list[Finding] = []
    for device in devices:
        findings += _reboot(facts, device)
        findings += _wan(facts, device)
        findings += _optics(facts, device)
        findings += _gateway_dhcp(facts, device)
    if devices:
        findings.append(_readout(facts, devices))
    return findings


def _boot_line(facts: Facts, device: DeviceReport, booted: object) -> Evidence:
    assert device.uptime_s is not None
    return Evidence(
        f"{device.label}: uptime {human_duration(device.uptime_s)} at {clock(facts.now)}, "
        f"so it booted at {booted}",
        at=iso(facts.now - timedelta(seconds=device.uptime_s)),
        source="device-login",
    )


def _reboot(facts: Facts, device: DeviceReport) -> list[Finding]:
    if device.uptime_s is None:
        return []
    booted = facts.now - timedelta(seconds=device.uptime_s)
    episodes = _episodes(facts)
    hits = [e for e in episodes if e.start - BOOT_EARLY <= booted <= e.events[-1].at + BOOT_LATE]
    boot = _boot_line(facts, device, day_clock(booted))
    if hits:
        lines = [
            boot,
            *(evidence_at(e.start, episode_text(e), "journal:kernel") for e in hits[-3:]),
        ]
        return [
            Finding(
                id="device.reboot-matches-link-drop",
                severity="warning",
                title=(
                    f"{device.label} restarted at {clock(booted)}, inside the link drop of "
                    f"{day_clock(hits[-1].start)}: the drop was this device rebooting"
                ),
                evidence=tuple(lines),
                confidence="CONFIRMED",
                next_check="look for what restarts it: an auto-reboot / maintenance schedule in "
                "its web UI, a power timer, a firmware auto-update, or a crash (ask the ISP "
                "for a provisioning window)",
                owner_must_act=True,
                source="device-login",
            )
        ]
    if timedelta(seconds=device.uptime_s) >= RECENT_BOOT:
        return []
    return [
        Finding(
            id="device.recent-reboot",
            severity="info",
            title=f"{device.label} restarted {human_duration(device.uptime_s)} ago",
            evidence=(boot,),
            confidence="CONFIRMED",
            next_check="a restart you did not do (power cut, crash, scheduled reboot): compare "
            "with `router diagnose --since 7d`, whose link drops show a recurring time",
            source="device-login",
        )
    ]


def _episodes(facts: Facts) -> list[link.Episode]:
    journal = facts.journal
    if journal is None or journal.error:
        return []
    return link.build_episodes(journal.links, journal.markers)


def _wan(facts: Facts, device: DeviceReport) -> list[Finding]:
    status = device.wan_status
    if device.role != "gateway" or not status or status.lower().startswith(WAN_UP_WORDS):
        return []
    text = f"WAN connection status: {status}"
    if device.wan_ip:
        text += f", address {device.wan_ip}"
    return [
        Finding(
            id="wan.down",
            severity="critical",
            title=f"{device.label} reports its internet connection as '{status}'",
            evidence=(Evidence(text, at=iso(facts.now), source="device-login"),),
            confidence="CONFIRMED",
            next_check="the provider side is down or the ONT lost its provisioning: check the "
            "optical status, the PON/LOS lamps and the ISP's outage page",
            owner_must_act=True,
            source="device-login",
        )
    ]


def _optics(facts: Facts, device: DeviceReport) -> list[Finding]:
    optics = device.optics
    if optics is None:
        return []
    stamp = iso(facts.now)

    def seen(text: str) -> Evidence:
        return Evidence(text, at=stamp, source="device-login")

    findings: list[Finding] = []
    if optics.link and any(word in optics.link.lower() for word in DOWN_WORDS):
        findings.append(
            _optic_finding(
                "optics.link-down",
                "critical",
                f"{device.label}: the optical link is '{optics.link}'",
                seen(f"optical link status: {optics.link}"),
                "check the fibre connector and bend radius at the ONT, then the ISP's outage page",
            )
        )
    rx = optics.rx_dbm
    if rx is not None and rx <= WEAK_RX_DBM:
        limit = f"usable down to about {WEAK_RX_DBM:.0f} dBm"
        findings.append(
            _optic_finding(
                "optics.weak-signal",
                "warning",
                f"{device.label}: the received light is weak ({rx:.1f} dBm)",
                seen(f"receive power {rx:.1f} dBm ({limit})"),
                "a dirty or bent fibre connector is the usual cause: clean it, check the bend; "
                "if the value stays this low, call the ISP",
            )
        )
    if rx is not None and rx >= OVERLOAD_RX_DBM:
        limit = f"receivers overload above about {OVERLOAD_RX_DBM:.0f} dBm"
        findings.append(
            _optic_finding(
                "optics.overload",
                "warning",
                f"{device.label}: the received light is too strong ({rx:.1f} dBm)",
                seen(f"receive power {rx:.1f} dBm ({limit})"),
                "report it to the ISP: the line needs an attenuator",
            )
        )
    return findings


def _optic_finding(
    ident: str, severity: str, title: str, evidence: Evidence, advice: str
) -> Finding:
    assert severity in ("critical", "warning")
    return Finding(
        id=ident,
        severity="critical" if severity == "critical" else "warning",
        title=title,
        evidence=(evidence,),
        confidence="CONFIRMED",
        next_check=advice,
        owner_must_act=True,
        source="device-login",
    )


def _gateway_dhcp(facts: Facts, device: DeviceReport) -> list[Finding]:
    server = facts.lease.server_id if facts.lease else None
    if device.role != "gateway" or device.dhcp_enabled is not True or not server:
        return []
    if server == device.address:
        return []
    return [
        Finding(
            id="dhcp.gateway-also-serves",
            severity="warning",
            title=(
                f"The DHCP server of {device.label} is ON, yet this host's lease comes from "
                f"{server}"
            ),
            evidence=(
                Evidence("LAN DHCP server: on", at=iso(facts.now), source="device-login"),
                Evidence(f"the current lease was handed out by {server}", source="nmcli"),
            ),
            confidence="CONFIRMED",
            next_check="two DHCP servers on one LAN give out conflicting leases: switch one "
            "off (the gateway's is the usual one to disable if another box is meant to serve)",
            owner_must_act=True,
            source="device-login",
        )
    ]


def _optics_text(optics: Optics) -> str:
    bits = [optics.link or "?"]
    if optics.rx_dbm is not None:
        bits.append(f"rx {optics.rx_dbm:.1f} dBm")
    if optics.tx_dbm is not None:
        bits.append(f"tx {optics.tx_dbm:.1f} dBm")
    if optics.temperature_c is not None:
        bits.append(f"{optics.temperature_c:.0f} °C")
    return "optics " + ", ".join(bits)


def _radio_text(radio: Radio) -> str:
    state = {True: "on", False: "off", None: "?"}[radio.enabled]
    channel = f" ch {radio.channel}" if radio.channel else ""
    return f"{radio.band} {state}{channel}"


def _wan_text(device: DeviceReport) -> str | None:
    if not device.wan_status:
        return None
    return f"WAN {device.wan_status}" + (f" ({device.wan_ip})" if device.wan_ip else "")


def _device_line(device: DeviceReport) -> str:
    dhcp = None
    if device.dhcp_enabled is not None:
        dhcp = f"LAN DHCP server {'on' if device.dhcp_enabled else 'off'}"
    parts = [
        f"uptime {human_duration(device.uptime_s)}" if device.uptime_s is not None else None,
        f"mode {device.mode}" if device.mode else None,
        _wan_text(device),
        _optics_text(device.optics) if device.optics is not None else None,
        dhcp,
        "radios " + ", ".join(_radio_text(r) for r in device.radios) if device.radios else None,
        "not readable: " + "; ".join(device.unavailable) if device.unavailable else None,
    ]
    shown = ", ".join(p for p in parts if p)
    return f"{device.label}: " + (shown or "answered, nothing to report")


def _readout(facts: Facts, devices: Sequence[DeviceReport]) -> Finding:
    stamp = iso(facts.now)
    return Finding(
        id="device.readout",
        severity="info",
        title=f"Read {len(devices)} device(s) with stored credentials",
        evidence=tuple(Evidence(_device_line(d), at=stamp, source="device-login") for d in devices),
        confidence="CONFIRMED",
        next_check="nothing to do: this is what the devices report about themselves "
        "(`router login` stores or removes the credentials)",
        source="device-login",
    )
