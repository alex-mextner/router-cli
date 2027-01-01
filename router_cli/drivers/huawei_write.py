"""Build writes reached via Huawei UPnP and individual rule removal commands.

The browser generates these POSTs in script, not in editable HTML forms. Only the
known page and parameter layout is accepted; counters compare rules by content
and WAN rather than display indexes that change when a row is removed.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from hashlib import sha256
from html.parser import HTMLParser

from .._errors import MissingTargetError, RouterError, UnsupportedError, UsageError
from ..htmlform import parse
from ..http import HttpRequest
from .base import WritePlan

UPNP = "/html/bbsp/upnp/upnp.asp"
_UPNP_OBJECTS = ("InternetGatewayDevice.X_HW_MainUPnP", "InternetGatewayDevice.X_HW_SlvUPnP")
_TOKEN_FIELD = "x.X_HW_Token"
_SWITCH = {"on": "1", "off": "0"}
_HEADERS = tuple[tuple[str, str], ...]
RuleContent = tuple[tuple[str, str], ...]
RuleIdentity = tuple[str, RuleContent, tuple[RuleContent, ...]]
_HTML_VOID = frozenset(
    (
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    )
)
_JS_STRINGS = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)"""
_JS_TEXT = re.compile(rf"({_JS_STRINGS})|//[^\r\n]*|/\*.*?\*/", re.S)
_JS_LITERAL = re.compile(_JS_STRINGS, re.S)
_INVISIBLE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\s*(?:!important)?\s*(?:;|$)",
    re.I,
)


def _code(script: str) -> str:
    return _JS_LITERAL.sub(lambda match: " " * len(match[0]), script)


def _unconditional(code: str, at: int) -> bool:
    if code[at].isspace():
        return False
    preceding = code[:at].rstrip()
    return (not preceding or preceding[-1] in ";}") and all(
        preceding.count(left) == preceding.count(right)
        for left, right in (("{", "}"), ("(", ")"), ("[", "]"))
    )


def _has_call(scripts: list[str], pattern: re.Pattern[str], *, at_top_level: bool = False) -> bool:
    for script in scripts:
        code = _code(script)
        for match in pattern.finditer(script):
            start = match.start()
            if not code[start].isspace() and (not at_top_level or _unconditional(code, start)):
                return True
    return False


class _WriteControls(HTMLParser):
    """Recognize the visible static controls and the known script-written tables."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self._stack: list[tuple[str, bool]] = []
        self.scripts: list[str] = []
        self.visible_scripts: list[str] = []
        self._script_active = False
        self.table_helper = False
        self.upnp_apply = False
        self.upnp_toggle = False
        self.feed(text)
        self.close()

    def _control(self, tag: str, attrs: dict[str, str]) -> None:
        if (
            tag == "script"
            and self._script_active
            and attrs.get("src", "").split("?", 1)[0] == "../../../resource/common/InitForm.asp"
        ):
            self.table_helper = True
        if tag == "button" and attrs.get("id") == "buttonApply":
            self.upnp_apply = bool(re.fullmatch(r"ApplyConfig\(\)\s*;?", attrs.get("onclick", "")))
        if tag == "li" and attrs.get("id") == "Enable":
            self.upnp_toggle = (
                attrs.get("realtype") == "CheckBox" and attrs.get("bindfield") == "x.Enable"
            )

    def _hidden(self, attrs: dict[str, str]) -> bool:
        return (
            bool(self._stack and self._stack[-1][1])
            or "hidden" in attrs
            or "disabled" in attrs
            or attrs.get("aria-hidden") == "true"
            or attrs.get("aria-disabled") == "true"
            or bool(_INVISIBLE.search(attrs.get("style", "")))
        )

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {key: value or "" for key, value in attrs_list}
        hidden = tag in ("template", "noscript") or self._hidden(attrs)
        if tag == "script":
            self._script_active = self._executable(attrs)
        if tag not in _HTML_VOID:
            self._stack.append((tag, hidden))
        if not hidden:
            self._control(tag, attrs)

    def _executable(self, attrs: dict[str, str]) -> bool:
        return attrs.get("type", "text/javascript") in (
            "text/javascript",
            "application/javascript",
        ) and not any(tag in ("template", "noscript") for tag, _ in self._stack)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _HTML_VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index][0] == tag:
                del self._stack[index:]
                break

    def handle_data(self, data: str) -> None:
        if not self._script_active or not self._stack or self._stack[-1][0] != "script":
            return
        script = _JS_TEXT.sub(lambda match: match[1] or "", data)
        self.scripts.append(script)
        if not self._stack[-1][1]:
            self.visible_scripts.append(script)

    def has_remove(self, page: str, selector: str) -> bool:
        table = re.escape(selector.removesuffix("rml"))
        generates_button = re.compile(
            rf"""\bHWShowTableListByType\(\s*1\s*,\s*(['"]){table}\1\s*,\s*true\s*,"""
        )
        handler = re.compile(
            rf"""\bRemoveInst\(\s*(['"]){re.escape(page)}\1\s*,\s*(['"]){selector}\2\s*\)"""
        )
        return (
            self.table_helper
            and _has_call(self.visible_scripts, generates_button, at_top_level=True)
            and _has_call(self.scripts, handler)
            and any("'del.cgi?RequestFile=' + url" in script for script in self.scripts)
        )


def _unavailable(control: str) -> UnsupportedError:
    return UnsupportedError(
        what=f"Huawei {control} is not offered to this account",
        why="the router did not expose the supported write control or form",
        how="check the router web UI; router-cli will not guess a write request",
    )


def _not_verified(control: str) -> RouterError:
    return RouterError(
        what=f"Huawei {control} read-back did not confirm the change",
        why="the router's settings differ from the requested result",
        how="inspect the router web UI before making another change",
    )


def _session_field(text: str, label: str) -> tuple[str, str]:
    page = parse(text)
    controls = [c for c in page.orphans if c.name == "onttoken"]
    controls.extend(c for form in page.forms for c in form.controls if c.name == "onttoken")
    if len(controls) != 1 or controls[0].type != "hidden" or controls[0].disabled:
        raise _unavailable(label)
    value = controls[0].value
    if not re.fullmatch(r"[^\s<>]{1,256}", value):
        raise _unavailable(label)
    return _TOKEN_FIELD, value


def _request(
    text: str, label: str, path: str, fields: tuple[tuple[str, str], ...], headers: _HEADERS
) -> HttpRequest:
    return HttpRequest(
        "POST",
        path,
        kind="write",
        fields=(*fields, _session_field(text, label)),
        headers=headers,
        secret_fields=frozenset({_TOKEN_FIELD}),
    )


def _flag(scripts: list[str], name: str) -> bool:
    declaration = re.compile(rf"\bvar\s+{name}\s*=\s*(['\"])([01])\1\s*;")
    assignment = re.compile(rf"\b{name}\s*=(?!=)")
    values: list[str] = []
    edits = 0
    for script in scripts:
        if name not in script:
            continue
        code = _code(script)
        edits += sum(1 for _ in assignment.finditer(code))
        values.extend(
            match[2]
            for match in declaration.finditer(script)
            if _unconditional(code, match.start())
        )
    if edits != 1 or len(values) != 1:
        raise _unavailable("UPnP")
    return values[0] == "1"


def upnp_flags(text: str) -> tuple[bool, bool]:
    scripts = _WriteControls(text).scripts
    return _flag(scripts, "enblMainUpnp"), _flag(scripts, "enblSlvUpnp")


def upnp_status(flags: tuple[bool, bool]) -> dict[str, bool | None]:
    main, secondary = flags
    return {"upnp": main if main == secondary else None, "main": main, "secondary": secondary}


def _upnp_submit(text: str) -> bool:
    controls = _WriteControls(text)
    compact = re.sub(r"\s+", "", "\n".join(controls.scripts))
    return (
        controls.upnp_apply
        and controls.upnp_toggle
        and "HWSetAction(null,url,Parameter,tokenvalue)" in compact
        and (
            f"'set.cgi?x={_UPNP_OBJECTS[0]}'+'&y={_UPNP_OBJECTS[1]}'"
            f"+'&RequestFile={UPNP.lstrip('/')}'"
        )
        in compact
        and all(
            compact.count(f'''newstSpecParaArray("{part}.Enable",getCheckVal('Enable'),1)''') == 1
            for part in ("x", "y")
        )
    )


def set_upnp(read: Callable[[], str], headers: _HEADERS, value: str) -> WritePlan:
    if value not in _SWITCH:
        raise UsageError(what="Huawei UPnP must be on or off", how="use `upnp=on` or `upnp=off`")
    text = read()
    upnp_flags(text)
    if not _upnp_submit(text):
        raise _unavailable("UPnP")
    raw = _SWITCH[value]
    expected = raw == "1"
    path = (
        f"/html/bbsp/upnp/set.cgi?x={_UPNP_OBJECTS[0]}&y={_UPNP_OBJECTS[1]}"
        f"&RequestFile={UPNP.lstrip('/')}"
    )
    request = _request(text, "UPnP", path, (("x.Enable", raw), ("y.Enable", raw)), headers)

    def readback() -> dict[str, bool | None]:
        try:
            flags = upnp_flags(read())
        except UnsupportedError as exc:
            raise _not_verified("UPnP") from exc
        if flags != (expected, expected):
            raise _not_verified("UPnP")
        return upnp_status(flags)

    return WritePlan(
        f"turn Huawei UPnP {value}", [request], destructive=True, verified=False, readback=readback
    )


def _content(row: dict[str, str]) -> RuleContent:
    return tuple(
        sorted((key, value) for key, value in row.items() if key not in ("domain", "flag"))
    )


def rule_identity(row: dict[str, str], ports: list[dict[str, str]]) -> RuleIdentity:
    wan = row["domain"].rsplit(".PortMapping.", 1)[0]
    return wan, _content(row), tuple(sorted(_content(port) for port in ports))


def delete_rule(
    *,
    text: str,
    host: str,
    page: str,
    label: str,
    selector: str,
    index: int,
    domains: list[str],
    identities: list[RuleIdentity],
    headers: _HEADERS,
    read_rules: Callable[[], tuple[list[RuleIdentity], object]],
    preview: Callable[[int], dict[str, object]],
) -> WritePlan:
    if not 0 <= index < len(domains):
        raise MissingTargetError(
            what=f"no Huawei {label} with number {index}", how="list the rules again"
        )
    ref = page.lstrip("/")
    if not _WriteControls(text).has_remove(ref, selector):
        raise _unavailable(f"removing a {label}")
    remaining = Counter(identities)
    selected = identities[index]
    if remaining[selected] != 1:
        raise _unavailable(f"removing an indistinguishable {label}")
    del remaining[selected]
    path = page.rsplit("/", 1)[0] + "/del.cgi?RequestFile=" + ref
    request = _request(text, label, path, ((domains[index], ""),), headers)

    def readback() -> object:
        actual, result = read_rules()
        if Counter(actual) != remaining:
            raise _not_verified(label)
        return result

    acknowledged = json.dumps([host, ref, domains[index], selected], separators=(",", ":")).encode()
    return WritePlan(
        f"delete Huawei {label} {index}",
        [request],
        destructive=True,
        verified=False,
        readback=readback,
        expect_rule=sha256(acknowledged).hexdigest(),
        target=preview(index),
        notes=["The router cannot make this delete conditional. Ensure no one else is editing."],
    )
