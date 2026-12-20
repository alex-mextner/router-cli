"""asuswrt_login — the ASUSWRT login page and the shape of the router's answers: which login
flow the page offers, its lock counters, and the ``error_status`` of an answer. Pure parsing,
no I/O; used by ``asuswrt``."""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from typing import Any

from .. import htmlform
from .asuswrt_values import as_int

# error_status values the firmware answers with (from the login page's own script).
BAD_CREDENTIALS = 3
TRY_AGAIN = 7
LOGGED_OUT = 8
OTHER_ADMIN = 9
CAPTCHA = 10
LOCKED_OUT = 11
_NO_TOKEN, _BAD_TOKEN = 1, 2
SESSION_LOST = frozenset({_NO_TOKEN, _BAD_TOKEN, LOGGED_OUT})
REFERER_REFUSED = frozenset({4, 5, 6})

_STATUS_RE = re.compile(r"""error_status["']?\s*[:=]\s*["']?(\d+)""")
_LOGIN_INFO_RE = re.compile(r"login_info\s*=\s*tryParseJSON\(\s*'(.*?)'\s*\)", re.DOTALL)
_MODEL_BLOCK_RE = re.compile(r'class="prod_madelName"[^>]*>\s*([^<]*?)\s*<')
_MODEL_VAR_RE = re.compile(r"""'([A-Za-z0-9][\w\-]{2,})'\s*==\s*'PRT-AX57_GO'""")


# ── the login page ───────────────────────────────────────────────────────────
@dataclass(frozen=True)
class LoginPage:
    """What the unauthenticated login page says: its flow, model and login counters."""

    flow: str  # "v2" | "legacy"
    model: str
    error_status: int | None
    lock_time_s: int
    error_num: int
    lock_warning: bool
    state_known: bool  # the page's login_error_info() could be read


def _login_flow(text: str) -> str | None:
    """ "v2" / "legacy": the action of the form that owns the login fields, not any mention of
    an endpoint in a script, a comment or another attribute. None when it is not one flow."""
    actions = {
        f.action.rsplit("/", 1)[-1]
        for f in htmlform.parse(text).forms
        if f.has("login_authorization") and f.has("login_passwd")
    }
    if actions >= {"login_v2.cgi", "login.cgi"}:
        return None  # two login forms: which one is live is a guess, and a guess costs an attempt
    if "login_v2.cgi" in actions:
        return "v2"
    return "legacy" if "login.cgi" in actions else None


def _page_model(text: str) -> str:
    block = _MODEL_BLOCK_RE.search(text)
    if block and not block.group(1).startswith("<#"):
        return html.unescape(block.group(1))
    var = _MODEL_VAR_RE.search(text)
    return var.group(1) if var else ""


# last_time_lock_warning as the page may spell it; anything else is not readable
_LOCK_WARNING = {"": False, "0": False, "false": False, "1": True, "true": True}


def _lock_warning(value: Any) -> bool | None:
    """Whether the page warns that one more bad login locks it (None: not a flag we know; an
    explicit null is not one either, only an absent field means "no warning")."""
    return _LOCK_WARNING.get(str(value).strip().lower())


def _page_login_state(text: str) -> tuple[dict[str, Any], bool]:
    """The page's ``login_error_info()`` object and whether its counters are readable (absent
    counters mean "no failures"; one that is there must be a number, and the lock warning must
    be a flag)."""
    raw = _LOGIN_INFO_RE.search(text)
    if not raw:
        return {}, False
    try:
        parsed = json.loads(raw.group(1))
    except ValueError:
        return {}, False
    if not isinstance(parsed, dict):
        return {}, False
    counter_ok = "error_num" not in parsed or as_int(parsed["error_num"]) is not None
    status_ok = str(parsed.get("error_status", "")).strip() in ("", *map(str, range(0, 12)))
    warning_ok = _lock_warning(parsed.get("last_time_lock_warning", "")) is not None
    return parsed, counter_ok and status_ok and warning_ok


def parse_login_page(text: str) -> LoginPage | None:
    """The login page of an ASUSWRT router, or None when ``text`` is not one."""
    if "login_authorization" not in text or "login_passwd" not in text:
        return None
    flow = _login_flow(text)
    if flow is None:
        return None
    info, known = _page_login_state(text)
    return LoginPage(
        flow=flow,
        model=_page_model(text),
        error_status=as_int(info.get("error_status")),
        lock_time_s=as_int(info.get("lock_time")) or 0,
        error_num=as_int(info.get("error_num")) or 0,
        lock_warning=_lock_warning(info.get("last_time_lock_warning", "")) is not False,
        state_known=known,
    )


_LOGIN_REDIRECT_RE = re.compile(r"location[^;]{0,60}Main_Login\.asp", re.IGNORECASE)


def is_login_answer(text: str) -> bool:
    """The login page itself, or the script/redirect that sends a client there: what the
    router answers a request whose session it no longer knows."""
    return parse_login_page(text) is not None or bool(_LOGIN_REDIRECT_RE.search(text))


def json_object(text: str) -> dict[str, Any] | None:
    body = text.lstrip("\ufeff \t\r\n")
    if not body.startswith("{"):
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def answer_status(text: str) -> tuple[int | None, dict[str, Any] | None]:
    """(``error_status`` or None, the JSON object or None for a non-JSON answer) of one answer."""
    data = json_object(text)
    if data is not None:
        return (as_int(data["error_status"]) if "error_status" in data else None), data
    found = _STATUS_RE.search(text)
    return (int(found.group(1)) if found else None), None
