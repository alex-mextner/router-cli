"""tp_link_legacy — reading the pre-2017 ``/userRpm`` pages of TP-Link routers, pure functions.

Those pages are HTML around JavaScript arrays (``var lanPara = new Array("aa-bb-...", ...)``):
:func:`js_array` reads one, the ``parse_*`` functions turn a page into the plain values the
driver needs. No I/O and no model types here: MAC and address cleaning stays in the driver.
The array layouts are the ones TP-Link's public emulator pages show; positions are used only
where that layout is documented there.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .._errors import RouterError

Scalar = str | int


def _read_string(text: str, i: int) -> tuple[str, int]:
    """The quoted string starting at ``text[i]`` and the index after it."""
    quote, j, chars = text[i], i + 1, []
    while j < len(text) and text[j] != quote:
        if text[j] == "\\" and j + 1 < len(text):
            j += 1
        chars.append(text[j])
        j += 1
    return "".join(chars), j + 1


def _read_number(text: str, i: int) -> tuple[int, int]:
    j = i + 1
    while j < len(text) and text[j].isdecimal():
        j += 1
    return (int(text[i:j]) if j - i <= 18 else 0), j  # a longer number is not a count


def _starts_number(text: str, i: int) -> bool:
    if text[i].isdecimal():
        return True
    return text[i] == "-" and i + 1 < len(text) and text[i + 1].isdecimal()


def js_array(text: str, name: str) -> list[Scalar] | None:
    """The values of ``var <name> = new Array(...)`` in a legacy page (strings and integers, in
    order, trailing ``0,0`` included), or None when the page has no such array. HTML comments
    are ignored: the pages keep an example array in one."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    start = re.search(rf"var\s+{re.escape(name)}\s*=\s*new\s+Array\s*\(", text)
    if start is None:
        return None
    values: list[Scalar] = []
    i = start.end()
    while i < len(text):
        if text[i] == ")":
            return values
        if text[i] in "\"'":
            string, i = _read_string(text, i)
            values.append(string)
        elif _starts_number(text, i):
            number, i = _read_number(text, i)
            values.append(number)
        else:
            i += 1
    return None


def as_int(value: Scalar | None, default: int = 0) -> int:
    return value if isinstance(value, int) else default


def _at(values: list[Scalar], index: int, default: int = 0) -> int:
    return as_int(values[index], default) if index < len(values) else default


def rows_of(
    values: list[Scalar] | None, count: int, stride: int, *, whole: bool = False
) -> list[list[Scalar]]:
    """``count`` rows of ``stride`` values. The count is the router's claim: the complete rows
    that are present are what is read (with ``whole``, fewer than announced is an error: a
    table a poll treats as the full list must not be a cut-off one); announced rows without any
    list are an error."""
    if values is None and count > 0:
        raise RouterError(
            what="a TP-Link page claims rows but has no list of them",
            why=f"{count} rows announced, the array is missing",
            how="not the page layout router-cli knows; report the model",
        )
    values = values or []
    complete = len(values) // stride if stride >= 1 else 0
    if not whole:
        complete = min(count, complete)  # the router's claim bounds what is read
    if whole and complete < count:
        raise RouterError(
            what="a TP-Link table has fewer rows than its page announces",
            why=f"{count} announced, {complete} complete rows present",
            how="the page is cut short or not the layout router-cli knows; refused so that "
            "clients missing from it are not taken for gone",
        )
    if not values or stride < 1:
        return []
    return [values[k * stride : (k + 1) * stride] for k in range(complete)]


@dataclass
class StatusPage:
    firmware: str = ""
    hardware: str = ""
    model: str = ""
    macs: list[str] = field(default_factory=list)  # LAN, radio, WAN: documented positions only
    lan: list[Scalar] = field(default_factory=list)
    wan: list[Scalar] = field(default_factory=list)


def _strings(values: list[Scalar] | None) -> list[str]:
    return [v for v in values or [] if isinstance(v, str)]


def _mac_at(values: list[Scalar], index: int) -> list[str]:
    value = values[index] if index < len(values) else None
    return [value] if isinstance(value, str) else []


def parse_status_page(page: str) -> StatusPage:
    texts = _strings(js_array(page, "statusPara"))
    hardware = next((v.strip() for v in texts if re.search(r"\sv\d", v)), "")
    lan = js_array(page, "lanPara") or []
    wlan = js_array(page, "wlanPara") or []
    wan = js_array(page, "wanPara") or []
    # The MAC sits at one position of each array (the SSID and every other text of wlanPara
    # is the router owner's to choose, a MAC-shaped one included): never scan for one.
    return StatusPage(
        firmware=next((v.strip() for v in texts if "Build" in v), ""),
        hardware=hardware,
        model=hardware.split(" v")[0].strip(),
        macs=_mac_at(lan, 0) + _mac_at(wlan, 4) + _mac_at(wan, 1),
        lan=lan,
        wan=wan,
    )


def parse_dhcp_page(page: str) -> list[dict[str, Scalar]]:
    """The DHCP client table: name, MAC, address, remaining lease (``Permanent`` or HH:MM:SS)."""
    para = js_array(page, "DHCPDynPara") or []
    if (_at(para, 1) or 4) != 4:  # name, MAC, address, lease: any other width is another layout
        raise RouterError(
            what="a TP-Link DHCP table has rows of an unexpected width",
            why=f"{_at(para, 1)} values per row, not 4",
            how="not the page layout router-cli knows; report the model",
        )
    rows = rows_of(js_array(page, "DHCPDynList"), _at(para, 0), 4, whole=True)
    return [
        {"name": r[0], "macaddr": r[1], "ipaddr": r[2], "leasetime": r[3]}
        for r in rows
        if len(r) >= 4
    ]


def parse_reservation_page(page: str) -> tuple[list[dict[str, Scalar]], int]:
    """(the reservations on this page, the page size)."""
    para = js_array(page, "DHCPStaticPara") or []
    rows = rows_of(js_array(page, "dhcpList"), _at(para, 2), _at(para, 3, 3) or 3)
    rules: list[dict[str, Scalar]] = [
        {"mac": r[0], "ip": r[1], "enable": "on" if r[2] else "off"} for r in rows if len(r) >= 3
    ]
    return rules, _at(para, 4)


def parse_station_page(page: str, number: int) -> tuple[list[str], bool]:
    """(the stations on page ``number``, whether another page follows)."""
    para = js_array(page, "wlanHostPara") or []
    total, size = _at(para, 0), _at(para, 2)
    on_page = max(0, min(total - (number - 1) * size, size)) if size else 0
    rows = rows_of(js_array(page, "hostList"), on_page, 4)
    more = bool(rows) and on_page >= size and number * size < total
    return [str(r[0]) for r in rows], more
