"""devices — what an authenticated read of the gateway or a mesh node adds to a diagnosis.

Reached from the adapter in ``commands/diagnose.py``: it opens a driver with the credential
``router login`` stored for exactly that device and hands the answers to
:func:`gateway_report` / :func:`mesh_node_report`, which keep only what a diagnosis uses.
The checks over these reports are in :mod:`.check_devices`. Nothing here talks to a device.

A report field is None when the device did not say (an older firmware, a page that differs):
the checks skip what is not there instead of guessing.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Optics:
    link: str | None = None
    rx_dbm: float | None = None
    tx_dbm: float | None = None
    temperature_c: float | None = None


@dataclass(frozen=True)
class Radio:
    band: str
    enabled: bool | None
    channel: int | None = None


@dataclass(frozen=True)
class DeviceReport:
    address: str
    role: str  # "gateway" | "mesh-node"
    label: str  # "Huawei HG8145X6-6Te at 192.168.0.1"
    driver: str
    uptime_s: int | None = None
    wan_status: str | None = None  # the internet connection's own words ("Connected")
    wan_ip: str | None = None
    optics: Optics | None = None
    dhcp_enabled: bool | None = None
    radios: tuple[Radio, ...] = ()
    mode: str | None = None  # a mesh node: "router" | "access point"
    unavailable: tuple[str, ...] = ()  # pages that could not be read, with why


def _text(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _flag(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _internet(connections: Sequence[Mapping[str, object]]) -> Mapping[str, object] | None:
    """The internet connection among the WAN connections (the first, if none says INTERNET)."""
    return next(
        (c for c in connections if c.get("internet")), connections[0] if connections else None
    )


def optics_from(raw: Mapping[str, object] | None) -> Optics | None:
    if not raw:
        return None
    return Optics(
        link=_text(raw.get("link")),
        rx_dbm=_number(raw.get("rx_dbm")),
        tx_dbm=_number(raw.get("tx_dbm")),
        temperature_c=_number(raw.get("temperature_c")),
    )


def _radio(band: str, raw: Mapping[str, object]) -> Radio:
    channel = _number(raw.get("channel"))
    return Radio(band, _flag(raw.get("enabled")), int(channel) if channel else None)


def gateway_report(
    *,
    address: str,
    label: str,
    driver: str,
    uptime_s: int | None,
    wan_ip: str | None,
    connections: Sequence[Mapping[str, object]] = (),
    optical: Mapping[str, object] | None = None,
    dhcp: Mapping[str, object] | None = None,
    radios: Mapping[str, Mapping[str, object]] | None = None,
    unavailable: Sequence[str] = (),
) -> DeviceReport:
    wan = _internet(connections)
    return DeviceReport(
        address=address,
        role="gateway",
        label=label,
        driver=driver,
        uptime_s=uptime_s,
        wan_status=_text(wan.get("status")) if wan else None,
        wan_ip=(_text(wan.get("ip")) if wan else None) or wan_ip,
        optics=optics_from(optical),
        dhcp_enabled=_flag(dhcp.get("enabled")) if dhcp else None,
        radios=tuple(_radio(band, raw) for band, raw in (radios or {}).items()),
        unavailable=tuple(unavailable),
    )


class MeshNodeLike(Protocol):
    """The part of ``router_cli.drivers.miwifi.MeshNode`` this module reads."""

    @property
    def ip(self) -> str | None: ...
    @property
    def reachable(self) -> bool: ...
    @property
    def mode(self) -> str: ...
    @property
    def uptime_s(self) -> int | None: ...
    @property
    def model(self) -> str | None: ...
    @property
    def name(self) -> str | None: ...


_MODES = {"router": "router", "ap": "access point"}


def mesh_node_report(node: MeshNodeLike) -> DeviceReport | None:
    """A node that answered and told its mode or uptime; None for anything else."""
    mode = _MODES.get(node.mode)
    if not node.reachable or node.ip is None or (mode is None and node.uptime_s is None):
        return None
    what = " ".join(p for p in ("Xiaomi", node.model or "") if p)
    name = f" '{node.name}'" if node.name else ""
    return DeviceReport(
        address=node.ip,
        role="mesh-node",
        label=f"{what}{name} at {node.ip}",
        driver="miwifi",
        uptime_s=node.uptime_s,
        mode=mode,
    )
