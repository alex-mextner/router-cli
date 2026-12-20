"""admin — what an admin session adds to a node's public answers, parsed.

Pure parsers for the answers ``router mesh`` reads with a stored login, besides
``misystem/status`` (uptime and LAN MAC; its shape is captured, anonymised, under
tests/fixtures/miwifi): ``xqnetwork/get_netmode`` (the node's network mode),
``xqnetwork/lan_info`` and ``xqnetwork/lan_dhcp`` (its own LAN address and DHCP server).

Those three are NOT captured from the owner's firmware (1.0.180): their shapes are what the
Xiaomi firmware family is publicly documented to answer (the OpenWrt forum threads about the
Redmi / Xiaomi routers' LuCI API: ``netmode`` 1 ``wifiapmode``, 2 ``lanapmode``, 3 ``whc_re``
(satellite), 4 ``whc_cap`` (mesh controller), 100 recovery; the UCI ``dhcp.lan.ignore`` flag
switches the DHCP server off). So the parsers look for the known keys at any depth, take
nothing they cannot name, and every fact keeps the raw key and value it came from, so a
person can check it; anything unrecognised is None (unknown), never a guess. Every conclusion
drawn from these facts is INFERRED unless a public answer says the same.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .model import AdminFacts, addr, flag, text, whole

NETMODES = {1: "wifiapmode", 2: "lanapmode", 3: "whc_re", 4: "whc_cap", 100: "recovery"}
_DHCP_ON_KEYS = frozenset(
    {"dhcp4enabled", "dhcpenabled", "dhcp_enabled", "dhcpenable", "enable_dhcp"}
)
_LAN_IP_KEYS = frozenset({"ip", "ipv4", "lanip", "lan_ip", "ipaddr"})
_MAX_DEPTH = 8  # an answer from another device is untrusted: never recurse without a bound


def _walk(value: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str, Any]]:
    """``(dotted path, lower-case key, value)`` of every dict key at any depth, in order."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            where = f"{path}.{key}" if path else str(key)
            yield where, str(key).lower(), item
            yield from _walk(item, where, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, f"{path}[{index}]", depth + 1)


def parse_netmode(data: Any) -> str | None:
    """The firmware's word for the node's network mode from ``get_netmode``: one of
    ``NETMODES``' words, or the raw text (lower-cased, 32 characters at most) when it is none
    of them; None when the answer has no ``netmode``. Firmware answers the number or the word."""
    word = text(data.get("netmode")) if isinstance(data, dict) else None
    if word is None:
        return None
    raw = word.lower()[:32]
    number = whole(word) if word.isdigit() else None
    return NETMODES.get(number, raw) if number is not None else raw


def _dhcp_state(key: str, value: Any) -> bool | None:
    """Whether the DHCP server is on, if this key says so. ``ignore`` is the UCI flag that
    switches it off."""
    state = flag(value)
    if state is None:
        return None
    if key == "ignore":
        return not state
    return state if key in _DHCP_ON_KEYS else None


def _dhcp(answers: list[tuple[str, Any]]) -> tuple[bool | None, str | None]:
    for endpoint, data in answers:
        for where, key, value in _walk(data):
            state = _dhcp_state(key, value)
            if state is not None:
                return state, f"{endpoint}: {where}={value!r}"
    return None, None


def _lan_ip(answers: list[tuple[str, Any]]) -> tuple[str | None, str | None]:
    for endpoint, data in answers:
        for where, key, value in _walk(data):
            ip = addr(value) if key in _LAN_IP_KEYS else None
            if ip:
                return ip, f"{endpoint}: {where}={ip}"
    return None, None


def parse_admin(netmode: Any, lan_info: Any, lan_dhcp: Any) -> AdminFacts:
    """The facts the three admin-only answers state; None for every one they do not."""
    answers = [("xqnetwork/lan_info", lan_info), ("xqnetwork/lan_dhcp", lan_dhcp)]
    lan_ip, lan_ip_from = _lan_ip(answers)
    dhcp_server, dhcp_from = _dhcp(answers)
    return AdminFacts(
        netmode=parse_netmode(netmode),
        lan_ip=lan_ip,
        lan_ip_from=lan_ip_from,
        dhcp_server=dhcp_server,
        dhcp_from=dhcp_from,
    )
