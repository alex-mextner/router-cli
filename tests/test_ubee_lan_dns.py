"""Ubee LAN DNS writes: the request is what a browser would send.

Field report (firmware 2.4.1015-SIP, see docs/ubee-lan-dns.md): ``router lan set dns1=...``
was accepted and read back, then the gateway fell back to the operator's DNS servers within
minutes. Is the write itself wrong? ``BrowserForm`` below renders the captured LAN Setup page
the way a browser does (its own parser, its own reading of the Apply button's JavaScript),
types the DNS octets into the inputs, clicks Apply and collects the successful controls. The
driver's request must be identical, so a revert cannot be blamed on a malformed POST.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from helpers import UbeeFake, creds, ubee_page

from router_cli.drivers.ubee_evw32c import UbeeEVW32C

DNS_PREFIX = {"dns1": "PrimaryDnsIpAddressIP", "dns2": "SecondaryDnsIpAddressIP"} | {
    "dns3": "ThirdDnsIpAddressIP"
}
NOT_SENT_TYPES = {"submit", "button", "image", "reset", "file"}


class BrowserForm(HTMLParser):
    """One named ``<form>`` of a page, as a browser would let a user fill in and submit it."""

    def __init__(self, page: str, form_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self._form_name = form_name
        self._inside = False
        self._in_script = False
        self.script = ""
        self.controls: list[dict[str, str]] = []
        self.feed(page)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key: value or "" for key, value in attrs}
        if tag == "script":
            self._in_script = True
        elif tag == "form":
            self._inside = attributes.get("name") == self._form_name
        elif tag == "input" and self._inside:
            self.controls.append(attributes)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "form":
            self._inside = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.script += data

    def _control(self, name: str) -> dict[str, str]:
        (control,) = [c for c in self.controls if c.get("name") == name]
        return control

    def type_into(self, name: str, text: str) -> None:
        control = self._control(name)
        assert "disabled" not in control, f"a user cannot type into disabled {name}"
        control["value"] = text

    def click_apply(self) -> None:
        """Press the submit button: run its ``onClick`` function, which sets a hidden flag."""
        (button,) = [c for c in self.controls if c.get("type", "").lower() == "submit"]
        function = re.sub(r"\(.*\)", "", button["onclick"]).strip()
        body = re.search(rf"function\s+{function}\s*\(\)\s*\{{(.*?)\}}", self.script, re.DOTALL)
        assert body, f"the page defines no {function}()"
        for field, value in re.findall(r"\.(\w+)\.value\s*=\s*(\w+)\s*;", body.group(1)):
            self._control(field)["value"] = value

    def successful(self) -> list[tuple[str, str]]:
        sent: list[tuple[str, str]] = []
        for control in self.controls:
            kind = control.get("type", "text").lower()
            if not control.get("name") or "disabled" in control or kind in NOT_SENT_TYPES:
                continue
            if kind in ("checkbox", "radio") and "checked" not in control:
                continue
            sent.append((control["name"], control.get("value", "")))
        return sent


def browser_submission(changes: dict[str, str]) -> list[tuple[str, str]]:
    form = BrowserForm(ubee_page("UbeeLanSetup.asp"), "UbeeLanSetup")
    for key, address in changes.items():
        for index, octet in enumerate(address.split(".")):
            form.type_into(f"{DNS_PREFIX[key]}{index}", octet)
    form.click_apply()
    return form.successful()


DNS = "192.168.0.56"
OBSERVED_WRITES = {
    "all three to the LAN resolver (first attempt)": {"dns1": DNS, "dns2": DNS, "dns3": DNS},
    "primary only, others 0.0.0.0 (second attempt)": {
        "dns1": DNS,
        "dns2": "0.0.0.0",
        "dns3": "0.0.0.0",
    },
    "primary only, others untouched": {"dns1": DNS},
}


@pytest.mark.parametrize("changes", OBSERVED_WRITES.values(), ids=OBSERVED_WRITES.keys())
def test_dns_write_is_exactly_what_a_browser_submits(changes: dict[str, str]) -> None:
    plan = UbeeEVW32C(UbeeFake(), creds()).plan_area("lan", changes)

    (request,) = plan.requests
    assert (request.method, request.path, request.kind) == ("POST", "/goform/UbeeLanSetup", "write")
    assert list(request.fields) == browser_submission(changes)
