"""tp_link — TP-Link home routers (Archer / TL-WR / Deco-less web UI), three firmware generations.

WHAT IS COVERED (and what is not)
    ``luci-aes``  the "encrypted LuCI" web UI of Archer C6/C80/AX-class firmware (2018 on):
                  unauthenticated ``POST /cgi-bin/luci/;stok=/login?form=keys`` gives the RSA key
                  the password is encrypted with, ``form=auth`` a second RSA key and a counter
                  (``seq``) the requests are signed with; the login and every later request body
                  is AES-128-CBC under a key and IV the client invents, plus an RSA-encrypted
                  ``sign``. The vendor's own web UI shows all of it (``js/libs/tpEncrypt.js``).
    ``luci-rsa``  the same URLs on newer firmware that answers ``form=keys`` only: the password
                  is RSA-encrypted, the requests are plain JSON.
    ``legacy``    the pre-2017 ``/userRpm/*.htm`` UI (TL-WR7xx/8xx/9xx, Archer C5/C7 v1-v2, ...):
                  cookie ``Authorization=Basic base64(user:md5(password))``, a 16-letter path
                  token handed out by ``LoginRpm.htm`` and pages that are JavaScript arrays.
    NOT covered: Deco / Omada (other APIs), 4G ``MR`` models, firmware that signs with SHA-256 or
    GCM (2023+ "BE" models), legacy firmware that wants the unhashed password in the cookie.

READS (all three): info (model, firmware, LAN/WAN/radio MACs), status, devices, DHCP leases,
    static DHCP reservations. Uptime is not reported: the modern status page only has the
    WAN connection's uptime (kept in ``Status.extra``), the legacy page's uptime index is not
    documented. WRITES: only reserving/unreserving an address on the modern UI, as a plan whose
    request shape comes from third-party descriptions (``verified=False``).

DETECTION (``probe``, GET-only) wants positive evidence: the SPA's script names
    (``tpEncrypt.js``, ``js/su/...``) on ``/`` or ``/webpages/login.html``, or ``userRpm`` /
    ``dynaform`` paths; a root that answers HTTP 401 counts only when ``/userRpm/Index.htm`` is
    401 as well and a nonexistent page is not. LuCI/OpenWrt, Xiaomi and Huawei pages carry none
    of these.

SESSION: the modern UI keeps ``sysauth`` in a cookie (``HttpTransport.cookies``) and ``stok``
    in the URL; the legacy one keeps its ``Authorization`` cookie in the same jar (scoped to the
    router's host, so a redirect cannot carry it away) and a path token in the URL.
    ``end_session`` logs out a session this driver opened. A login is sent once (never
    retried). A read the router refuses (HTTP 403/401) renews the session once per command, and
    only when that session had already answered something; any other refusal is a page this
    account cannot read, and an optional page's refusal is swallowed.

WRITES are plans of two ``Deferred`` steps (send, then check the answer's ``success`` and read
    the table back), so the session token is never in a plan's output, the body is signed when it
    is sent, and a write the router rejects or silently drops is an error, not "done".

Protocol facts (URLs, key names, the signature) are from TP-Link's public web UI JavaScript and
third-party write-ups; this module is an independent implementation and every parser is
checked against synthetic fixtures only — no TP-Link device was available.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
import string
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from http.cookiejar import Cookie, CookieJar
from typing import Any, ClassVar
from urllib.parse import urlsplit

from .._errors import (
    MissingTargetError,
    NotLoggedInError,
    RouterCliError,
    RouterError,
    UsageError,
    internal,
    unsupported,
)
from ..http import DryRunTransport, HttpRequest, HttpTransport, Kind, Transport
from ..models import (
    Device,
    Lease,
    Reservation,
    RouterInfo,
    Status,
    WanInfo,
    is_ipv4,
    is_mac,
    normalize_mac,
    validate_ipv4,
)
from .base import BaseDriver, Capability, Deferred, WritePlan
from .tp_link_crypto import (
    aes_decrypt_b64,
    aes_encrypt_b64,
    rsa_encrypt_hex,
    rsa_encrypt_pieces_hex,
)
from .tp_link_legacy import (
    js_array,
    parse_dhcp_page,
    parse_reservation_page,
    parse_station_page,
    parse_status_page,
)

LUCI = "/cgi-bin/luci/;stok="
# The array each legacy page always defines (empty or not): without it the page is not the
# page, whatever its status line says.
LEGACY_ANCHORS = {
    "StatusRpm.htm": "lanPara",
    "WlanStationRpm.htm": "wlanHostPara",
    "AssignedIpAddrListRpm.htm": "DHCPDynPara",
    "FixMapCfgRpm.htm": "DHCPStaticPara",
}
_SESSION_IN_TEXT = re.compile(r";stok=[0-9A-Za-z]+|/[A-Za-z]{16}/userRpm/")
SESSION_GONE_CODES = frozenset({"timeout", "not login", "login required", "session timeout"})

# The web UI's script names: what the unauthenticated SPA shell carries.
_SPA_RE = re.compile(r"tpEncrypt\.js|js/su/(?:char|language)\.js|js/libs/encrypt\.js", re.I)
_LEGACY_RE = re.compile(r"userRpm/|dynaform/", re.I)
_MODEL_RE = re.compile(
    r"\b(Archer\s?[A-Z]{1,3}\d{1,4}[A-Za-z0-9]*|TL-[A-Z]{1,4}\d{2,5}[A-Za-z]*|"
    r"TD-W\d{3,5}[A-Za-z]*|Mercusys\s?[A-Z]{1,3}\d{1,4}[A-Za-z0-9]*)"
)
_HTTP_STATUS_RE = re.compile(r"answered HTTP (\d{3})")
# The login answer is a script that sends the browser to the session's first page; a page that
# merely links to Index.htm (a login error with a way back) is not a login.
_LEGACY_TOKEN_RE = re.compile(
    r"""location(?:\.href)?\s*=\s*["'][^"']*?/(?:([A-Za-z]{16})/)?userRpm/Index\.htm["']"""
)
_STOK_RE = re.compile(r"[0-9A-Za-z]{1,128}")
CANARY_PATH = "/router-cli-probe-nonexistent.htm"
# What the probe says when the page names no model; the vendor is printed beside it.
GENERIC_MODEL = "router"


# ── detection ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Detected:
    generation: str  # "luci" (both modern flavours) | "legacy"
    model: str


def _redact(text: str) -> str:
    """``text`` without the session it may carry in a URL."""
    return _SESSION_IN_TEXT.sub(
        lambda m: ";stok=<session>" if m.group(0).startswith(";") else "/<session>/userRpm/", text
    )


def _cookie_domain(host: str) -> str:
    """The domain a jar matches ``host`` against: a single-label name is ``name.local`` to it."""
    return host if "." in host or ":" in host else f"{host}.local"


def _shown(text: Any, limit: int = 100) -> str:
    """Router-supplied text for an error line: printable only, short, without a session."""
    clean = "".join(c if c.isprintable() else " " for c in str(text))
    return _redact(clean.strip())[:limit]


def _named(model: str) -> str:
    return "" if model == GENERIC_MODEL else model


def _http_status(exc: RouterError) -> int | None:
    match = _HTTP_STATUS_RE.search(exc.what)
    return int(match.group(1)) if match else None


def _model_in(text: str) -> str:
    match = _MODEL_RE.search(text)
    if match:
        return " ".join(match.group(1).split())
    return "Mercusys router" if "mercusys" in text.lower() else GENERIC_MODEL


def _get(transport: Transport, path: str) -> str | int | None:
    """The page, or the HTTP status it answered (an int), or None for any other refusal."""
    try:
        return transport.get(path)
    except RouterError as exc:
        return _http_status(exc)


def identify(transport: Transport) -> Detected | None:
    """GET-only: which TP-Link web UI is at ``transport``, or None. Never logs in."""
    root = _get(transport, "/")
    if isinstance(root, str):
        if _SPA_RE.search(root):
            return Detected("luci", _model_in(root))
        if "luci-static" not in root and "webpages/" in root:
            login = _get(transport, "/webpages/login.html")
            if isinstance(login, str) and _SPA_RE.search(login):
                return Detected("luci", _model_in(root + login))
        if _LEGACY_RE.search(root):
            return Detected("legacy", _model_in(root))
        return None
    # A Basic-style wall on the root says nothing; TP-Link's own page behind it does:
    # /userRpm/Index.htm is 401 where a page that does not exist is not.
    if (
        root == 401
        and _get(transport, "/userRpm/Index.htm") == 401
        and _get(transport, CANARY_PATH) == 404
    ):
        return Detected("legacy", GENERIC_MODEL)
    return None


MAX_LEASE_S = 10 * 365 * 86400


def _remaining_s(value: Any) -> int | None:
    """A lease's remaining time: seconds, or ``HH:MM:SS`` (legacy pages: ``Permanent`` -> None;
    so is anything that is not a plausible duration)."""
    text = str(value).strip()

    def digits(part: str) -> bool:
        return part.isascii() and part.isdigit() and len(part) <= 12

    if digits(text):
        seconds = int(text)
    else:
        parts = text.split(":")
        if len(parts) != 3 or not all(digits(p) for p in parts):
            return None
        seconds = int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2])
    return seconds if 0 < seconds <= MAX_LEASE_S else None


def _expiry(remaining_s: int | None) -> str | None:
    if remaining_s is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + remaining_s))


def _client_of(row: dict[str, Any], *, wired: bool) -> Device | None:
    """One entry of the status page's client lists (the wire type may also say ``wired``)."""
    mac = _mac_or_none(row.get("macaddr"))
    if mac is None:
        return None
    kind = str(row.get("wire_type") or "")
    wired = wired or kind.lower() == "wired"
    return Device(
        mac=mac,
        ip=_clean_ip(row.get("ipaddr")),
        hostname=_name_or_none(row.get("hostname")),
        interface="lan" if wired else "wifi",
        band=None if wired else _band(kind),
    )


def _clean_ip(value: Any) -> str | None:
    text = str(value or "").strip()
    return text if is_ipv4(text) and text != "0.0.0.0" else None


def _mac_or_none(value: Any) -> str | None:
    text = str(value or "").strip()
    if not is_mac(text):
        return None
    mac = normalize_mac(text)
    return None if mac == "00:00:00:00:00:00" else mac


def _add_mac(macs: list[str], value: Any) -> None:
    mac = _mac_or_none(value)
    if mac and mac not in macs:
        macs.append(mac)


def _band(kind: Any) -> str | None:
    text = str(kind or "").lower()
    for prefix in ("iot_", "guest_"):
        text = text.removeprefix(prefix)
    if text.startswith("2.4") or text.startswith("2g"):
        return "2.4GHz"
    if text.startswith("5"):
        return "5GHz"
    if text.startswith("6"):
        return "6GHz"
    return None


def _tp_mac(mac: str) -> str:
    """The form TP-Link tables store: ``AA-BB-CC-DD-EE-FF``."""
    return normalize_mac(mac).upper().replace(":", "-")


def _name_or_none(value: Any) -> str | None:
    text = str(value or "").strip()
    return None if text.lower() in ("", "none", "unknown") else text


def _list_of(data: Any, *keys: str) -> list[dict[str, Any]]:
    """Table answers come as a bare list, ``{}`` (empty) or a list under a key, by firmware."""
    if isinstance(data, dict):
        if not data:
            return []
        for key in keys:
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            raise RouterError(
                what="a TP-Link table answer has no list in it",
                why=f"keys: {', '.join(sorted(data)) or 'none'}",
                how="this firmware shapes the table differently; report the model",
            )
    if not isinstance(data, list):
        raise RouterError(what="a TP-Link table answer is not a list", why=str(data)[:80], how="")
    if not all(isinstance(row, dict) for row in data):
        raise RouterError(
            what="a TP-Link table has an entry that is not a row",
            why="a table read this way would shift the position of every later row",
            how="not the firmware shape router-cli knows; report the model",
        )
    return list(data)


class _Refused(RouterError):
    """The router understood the request and answered ``success: false``; ``details`` is the
    answer's own block (lockout counters and the like)."""

    details: dict[str, Any]


class _PageRefused(RouterError):
    """A page the router will not serve to this session (not a failed login or answer)."""


class _SessionGone(NotLoggedInError):
    """The router no longer knows this session (HTTP 403 / 401, or an expiry error code)."""


@dataclass
class _Luci:
    """What a modern-UI login leaves behind."""

    stok: str
    key: str = ""  # AES key / IV (16 characters each); empty on the RSA-only flavour
    iv: str = ""
    seq: int = 0
    sign_n: int = 0
    sign_e: int = 0
    digest: str = ""
    reads_ok: int = 0  # answered reads: a session that never worked has not "expired"

    @property
    def encrypted(self) -> bool:
        return bool(self.key)


@dataclass
class _Legacy:
    token: str | None
    reads_ok: int = 0


@dataclass
class _Keys:
    """The unauthenticated key material of one login attempt."""

    pwd_n: int
    pwd_e: int
    sign_n: int = 0
    sign_e: int = 0
    seq: int = 0
    encrypted: bool = False


class TpLink(BaseDriver):
    name: ClassVar[str] = "tp_link"
    title: ClassVar[str] = "TP-Link routers (Archer / TL-WR web UI, encrypted LuCI and legacy)"
    vendor: ClassVar[str] = "TP-Link"
    capabilities: ClassVar[frozenset[Capability]] = frozenset(
        {
            Capability.STATUS,
            Capability.DEVICES,
            Capability.LEASES,
            Capability.RESERVE,
            Capability.LOGIN,
        }
    )
    reservation_names: ClassVar[bool] = True
    notes: ClassVar[list[str]] = [
        "needs stored credentials (`router login --driver tp_link`): the web UI has no open pages",
        "modern UI (Archer C6/AX): RSA + AES login and signed requests; legacy /userRpm UI: "
        "Authorization cookie + path token; both read-only except static leases on the modern UI",
        "a login is sent once; the web UI admits one admin, so it may sign out a browser session",
        "uptime is not reported by these firmwares' status pages",
        "verified against fixtures only; no TP-Link device was available while writing it",
    ]

    def __init__(self, transport: Transport, credentials: Any = None) -> None:
        super().__init__(transport, credentials)
        self._found: Detected | None = None
        self._luci: _Luci | None = None
        self._legacy: _Legacy | None = None
        self._opened = False
        # re-logins one command may spend on a session the router dropped
        self._renewals_left = 1
        self._memo: dict[str, Any] = {}
        if isinstance(transport, HttpTransport) and transport.cookies is None:
            transport.cookies = CookieJar()

    # ── detection ────────────────────────────────────────────────────────────
    @classmethod
    def probe(cls, transport: Transport) -> str | None:
        found = identify(transport)
        return found.model if found else None

    def _detected(self) -> Detected:
        if self._found is None:
            self._found = identify(self.transport)
        if self._found is None:
            raise RouterError(
                what=f"{self.host} is not a TP-Link web UI router-cli knows",
                why="neither the encrypted-LuCI shell (tpEncrypt.js) nor /userRpm pages answered",
                how="check the host and driver (`router detect`)",
            )
        return self._found

    def preflight(self) -> str | None:
        found = self._detected()
        flow = (
            "RSA-encrypted password handshake"
            if found.generation == "luci"
            else "Authorization-cookie login"
        )
        return (
            f"{found.model}: {flow}; router-cli sends your password once and never retries. "
            "The web UI admits one admin at a time: logging in may sign out a browser session."
        )

    # ── session ──────────────────────────────────────────────────────────────
    def _jar(self) -> CookieJar | None:
        jar = getattr(self.transport, "cookies", None)
        return jar if isinstance(jar, CookieJar) else None

    def session_active(self) -> bool:
        return self._luci is not None or self._legacy is not None

    def login(self, user: str, password: str) -> None:
        user = user or "admin"
        self._luci = self._legacy = None
        self._memo = {}
        jar = self._jar()
        if jar is not None:
            jar.clear()
        if self._detected().generation == "legacy":
            self._login_legacy(user, password)
        else:
            self._login_luci(user, password)
        self._opened = True

    def _ensure_session(self) -> None:
        if self.session_active():
            return
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="no active admin session on the TP-Link router",
                why="its pages need a login and no credentials are stored",
                how=f"run `router login --driver {self.name} --host {self.bare_host}`",
            )
        self.login(*creds)

    def _headers(self) -> tuple[tuple[str, str], ...]:
        return (("Referer", f"{self.host}/webpages/index.html"), ("Origin", self.host))

    def _send(self, request: HttpRequest) -> str:
        """``transport.send``; an HTTP error names the URL, and the URL holds the session
        (``;stok=...``, the legacy path token): it is cut out before the error is shown."""
        try:
            return self.transport.send(request)
        except RouterError as exc:
            raise RouterError(what=_redact(exc.what), why=_redact(exc.why), how=exc.how) from None

    # ── modern UI: login ─────────────────────────────────────────────────────
    def _plain(self, form: str) -> Any:
        """An unauthenticated ``login?form=...`` read; the ``data`` block of its answer."""
        request = HttpRequest(
            "POST",
            f"{LUCI}/login?form={form}&operation=read",
            kind="login",
            fields=(("operation", "read"),),
            headers=self._headers(),
        )
        return self._envelope(self._send(request), None).get("data")

    @staticmethod
    def _key_pair(value: Any, what: str) -> tuple[int, int]:
        try:
            n, e = value
            return int(str(n), 16), int(str(e), 16)
        except (TypeError, ValueError) as exc:
            raise RouterError(
                what=f"the router's {what} is not an RSA key",
                why=str(value)[:80],
                how="this is not the firmware flow router-cli knows; report the model",
            ) from exc

    def _keys(self) -> _Keys:
        data = self._plain("keys")
        password = data.get("password") if isinstance(data, dict) else None
        pwd_n, pwd_e = self._key_pair(password, "password key")
        keys = _Keys(pwd_n, pwd_e)
        try:
            auth = self._plain("auth")
        except _Refused as exc:
            if exc.details or re.search(r"lock|exceed|attempt|too many", exc.why, re.I):
                raise  # counters, or a lock: not "no such form", and not a reason to try again
            return keys  # the router says it has no such form: the RSA-only flavour
        except RouterError as exc:
            if _http_status(exc) != 404:
                raise  # a broken answer is not "RSA-only": no password goes out in a guess
            return keys
        auth = auth if isinstance(auth, dict) else {}
        if not auth.get("key") and "seq" not in auth:
            return keys  # answered, and offers no signing key
        if not auth.get("key") or "seq" not in auth:
            raise RouterError(
                what="the router's signing key answer is incomplete",
                why=f"keys present: {', '.join(sorted(auth)) or 'none'}",
                how="not the firmware flow router-cli knows; report the model",
            )
        keys.sign_n, keys.sign_e = self._key_pair(auth["key"], "signing key")
        try:
            keys.seq = int(auth["seq"])
        except (TypeError, ValueError, OverflowError) as exc:
            raise RouterError(
                what="the router's request counter is not a number",
                why=str(auth["seq"])[:40],
                how="report the model",
            ) from exc
        keys.encrypted = True
        return keys

    def _login_luci(self, user: str, password: str) -> None:
        try:
            keys = self._keys()
        except RouterCliError as exc:
            raise RouterError(
                what="the TP-Link router did not give its login keys",
                why=f"{exc.what}: {exc.why}" if exc.why else exc.what,
                how="no password was sent; check the host and driver (`router detect`)",
            ) from exc
        try:
            enc_password = rsa_encrypt_hex(password.encode(), keys.pwd_n, keys.pwd_e)
        except ValueError as exc:
            raise UsageError(
                what="the password is too long for this router's login key",
                why=str(exc),
                how="the web UI cannot take it either; set a shorter admin password",
            ) from exc
        session, request = self._login_request(keys, user, password, enc_password)
        try:
            envelope = self._envelope(self._send(request), session if keys.encrypted else None)
        except _Refused as exc:
            raise self._rejected(exc) from exc
        except RouterCliError as exc:
            raise self._not_understood(exc.what, exc.why) from exc
        data = envelope.get("data")
        stok = data.get("stok") if isinstance(data, dict) else None
        if not isinstance(stok, str) or not _STOK_RE.fullmatch(stok):
            raise self._not_understood("the login answer carries no usable session token", "")
        session.stok = stok
        self._luci = session

    def _login_request(
        self, keys: _Keys, user: str, password: str, enc_password: str
    ) -> tuple[_Luci, HttpRequest]:
        """The login POST and the session it will open: AES-encrypted and signed under a fresh
        key and IV, or (RSA-only firmware) the bare form."""
        path = f"{LUCI}/login?form=login"
        if not keys.encrypted:
            request = HttpRequest(
                "POST",
                path,
                kind="login",
                fields=(("operation", "login"), ("password", enc_password)),
                secret_fields=frozenset({"password"}),
                headers=self._headers(),
            )
            return _Luci(stok=""), request
        session = _Luci(
            stok="",
            key="".join(secrets.choice(string.digits) for _ in range(16)),
            iv="".join(secrets.choice(string.digits) for _ in range(16)),
            seq=keys.seq,
            sign_n=keys.sign_n,
            sign_e=keys.sign_e,
            digest=hashlib.md5((user + password).encode()).hexdigest(),
        )
        body = f"operation=login&password={enc_password}&confirm=true"
        return session, self._encrypted(session, path, body, kind="login", login=True)

    @staticmethod
    def _rejected(
        refusal: _Refused | None = None, what: str = "", why: str = ""
    ) -> NotLoggedInError:
        """A login the router refused: a locked one says for how long, a rejected password
        what the router counted. Nothing is retried."""
        details = refusal.details if refusal is not None else {}
        remain = details.get("remainTime")
        if remain not in (None, "", 0, "0"):
            return NotLoggedInError(
                what="the TP-Link router has locked its login",
                why=f"too many bad attempts; {remain} s of the lock are left",
                how="wait for the lock to end, then `router login`; do not retry meanwhile",
            )
        return NotLoggedInError(
            what="the TP-Link router rejected the login",
            why=refusal.why if refusal is not None else (f"{what}: {why}" if why else what),
            how="check the admin password (the web UI has no user name); router-cli does not "
            "retry, and the router locks its login after repeated bad passwords",
        )

    @staticmethod
    def _not_understood(what: str, why: str) -> RouterError:
        return RouterError(
            what="the TP-Link router's login answer was not understood",
            why=f"{what}: {why}" if why else what,
            how="the password may be right: do not retry; report the model and firmware "
            "(`router detect --json`) — this may be a firmware generation not covered",
        )

    # ── modern UI: requests ──────────────────────────────────────────────────
    def _encrypted(
        self,
        s: _Luci,
        path: str,
        plaintext: str,
        *,
        kind: Kind,
        login: bool = False,
        note: str = "",
    ) -> HttpRequest:
        data = aes_encrypt_b64(s.key, s.iv, plaintext)
        sign_text = f"h={s.digest}&s={s.seq + len(data)}"
        if login:
            sign_text = f"k={s.key}&i={s.iv}&{sign_text}"
        sign = rsa_encrypt_pieces_hex(sign_text, s.sign_n, s.sign_e)
        return HttpRequest(
            "POST",
            path,
            kind=kind,
            fields=(("sign", sign), ("data", data)),
            secret_fields=frozenset({"sign", "data"}),
            note=note,
            headers=self._headers(),
        )

    @staticmethod
    def _envelope(text: str, crypto: _Luci | None) -> dict[str, Any]:
        """Parse an answer into ``{"success": true, "data": ...}``, decrypting when the data is
        an AES block; raise on ``success: false`` and on anything that is not JSON."""
        try:
            outer = json.loads(text)
        except ValueError as exc:
            raise RouterError(
                what="the TP-Link router's answer is not JSON",
                why=_shown(text) or "empty answer",
                how="is this a TP-Link web UI router-cli knows? try `router detect`",
            ) from exc
        if not isinstance(outer, dict):
            raise RouterError(what="unexpected TP-Link answer", why=_shown(text), how="")
        envelope = outer
        payload = outer.get("data")
        if isinstance(payload, str) and crypto is not None and crypto.encrypted:
            try:
                inner = json.loads(aes_decrypt_b64(crypto.key, crypto.iv, payload))
            except (ValueError, binascii.Error) as exc:
                raise RouterError(
                    what="could not decrypt the TP-Link router's answer",
                    why=str(exc),
                    how="the session key was not accepted; log in again",
                ) from exc
            if isinstance(inner, dict):
                envelope = inner
        elif crypto is not None and crypto.encrypted and outer.get("success") is True:
            raise RouterError(
                what="the TP-Link router's answer is not encrypted",
                why="a session that signs and encrypts accepts no plain success",
                how="something other than the router answered; check the host",
            )
        if envelope.get("success") is not True:
            raise _failure(envelope)
        return envelope

    def _call(
        self, form: str, operation: str = "read", params: dict[str, str] | None = None
    ) -> Any:
        """One authenticated read: ``form`` is ``admin/status?form=all``; returns ``data``."""
        s = self._luci
        assert s is not None
        path = f"{LUCI}{s.stok}/{form}&operation={operation}"
        values = {"operation": operation, **(params or {})}
        if s.encrypted:
            request = self._encrypted(s, path, urllib.parse.urlencode(values), kind="read")
        else:
            request = HttpRequest(
                "POST", path, kind="read", json_body=values, headers=self._headers()
            )
        try:
            return self._envelope(self._send(request), s).get("data")
        except RouterError as exc:
            if _http_status(exc) in (401, 403):
                raise _SessionGone(
                    what="the TP-Link router ended the session", why=exc.what, how=""
                ) from exc
            raise

    def _may_renew(self, reads_ok: int) -> bool:
        """Whether a refused read means "the session expired" (log in once more) rather than
        "this page is not for us": only a session that already answered, and only once per
        command, so another admin taking over cannot make one command evict them repeatedly."""
        return reads_ok > 0 and self._renewals_left > 0 and self.credentials is not None

    def _renew(self) -> None:
        self._renewals_left -= 1
        creds = self.credentials() if self.credentials else None
        if creds is None:
            raise NotLoggedInError(
                what="the TP-Link router ended the session and no credentials are stored",
                why="a read was refused after earlier reads had worked",
                how=f"run `router login --driver {self.name} --host {self.bare_host}`",
            )
        self.login(*creds)

    @staticmethod
    def _refused(page: str, gone: NotLoggedInError) -> RouterError:
        return _PageRefused(
            what=f"the TP-Link router refused {page}",
            why=gone.why or gone.what,
            how="this page is not available to this session; if every command fails, "
            "`router login` again",
        )

    def _read(self, form: str, operation: str = "read", *, optional: bool = False) -> Any:
        """A modern-UI read, memoised per command; logs in first. When the router drops a
        session that had been working, the command logs in once more — but never for an
        ``optional`` page, whose refusal only means that page is missing."""
        key = f"{form}|{operation}"
        if key in self._memo:
            return self._memo[key]
        self._ensure_session()
        assert self._luci is not None
        try:
            value = self._call(form, operation)
        except _SessionGone as gone:
            if optional or not self._may_renew(self._luci.reads_ok):
                raise self._refused(form, gone) from gone
            self._renew()
            assert self._luci is not None
            try:
                value = self._call(form, operation)
            except _SessionGone as again:
                raise self._refused(form, again) from again
        self._luci.reads_ok += 1
        self._memo[key] = value
        return value

    def _try(self, form: str, operation: str = "read") -> Any:
        """An optional read: None when this firmware does not have the page."""
        try:
            return self._read(form, operation, optional=True)
        except RouterError:
            return None

    # ── legacy UI ────────────────────────────────────────────────────────────
    def _seed_legacy_cookie(self, value: str) -> None:
        """The ``Authorization`` cookie goes in the transport's jar, scoped to the router's
        host: a redirect to another origin does not carry it (a manual header would be)."""
        jar = self._jar()
        if jar is None:
            internal("the legacy TP-Link flow needs a transport that can hold a session cookie")
        jar.set_cookie(
            Cookie(
                version=0,
                name="Authorization",
                value=value,
                port=None,
                port_specified=False,
                domain=_cookie_domain(urlsplit(self.host).hostname or ""),
                domain_specified=False,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=False,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={},
            )
        )

    def _drop_cookies(self) -> None:
        jar = self._jar()
        if jar is not None:
            jar.clear()

    def _login_legacy(self, user: str, password: str) -> None:
        digest = hashlib.md5(password.encode()).hexdigest()
        basic = base64.b64encode(f"{user}:{digest}".encode()).decode()
        self._seed_legacy_cookie(urllib.parse.quote(f"Basic {basic}"))
        request = HttpRequest(
            "GET",
            "/userRpm/LoginRpm.htm?Save=Save",
            kind="login",
            headers=(("Referer", f"{self.host}/"),),
        )
        try:
            text = self._send(request)
        except RouterError as exc:
            self._drop_cookies()
            raise self._rejected(what=exc.what, why=exc.why) from exc
        match = _LEGACY_TOKEN_RE.search(re.sub(r"<!--.*?-->", "", text, flags=re.S))
        if match is None:
            self._drop_cookies()
            raise self._rejected(what="the answer does not open a session", why=text[:80].strip())
        self._legacy = _Legacy(token=match.group(1))
        try:  # a login is only one when the session reads a data page: verify before keeping it
            self._legacy_page("StatusRpm.htm")
        except RouterCliError as exc:
            self._legacy = None
            self._drop_cookies()
            raise self._rejected(what="the session page is not served", why=exc.why) from exc

    def _legacy_path(self, page: str) -> str:
        assert self._legacy is not None
        prefix = f"/{self._legacy.token}" if self._legacy.token else ""
        return f"{prefix}/userRpm/{page}"

    def _legacy_get(self, page: str, kind: Kind = "read") -> str:
        path = self._legacy_path(page)
        return self._send(
            HttpRequest("GET", path, kind=kind, headers=(("Referer", self.host + path),))
        )

    def _legacy_fetch(self, page: str) -> str:
        """The page, or ``_SessionGone``: a 401/403, and also a 200 that is not the data page
        (a login page for a dead token) — a page without its array is not an empty table."""
        try:
            text = self._legacy_get(page)
        except RouterError as exc:
            if _http_status(exc) not in (401, 403):
                raise
            raise _SessionGone(
                what="the TP-Link router refused the session", why=exc.what, how=""
            ) from exc
        anchor = LEGACY_ANCHORS[page.split("?")[0]]
        if js_array(text, anchor) is None:
            raise _SessionGone(
                what="the TP-Link router answered with a page that is not the data page",
                why=f"{page.split('?')[0]} has no {anchor}",
                how="",
            )
        return text

    def _legacy_page(self, page: str) -> str:
        """One legacy page (``StatusRpm.htm``, ``WlanStationRpm.htm?Page=2``), memoised; the
        session is renewed once per command when the router drops one that was working."""
        if page in self._memo:
            return str(self._memo[page])
        self._ensure_session()
        assert self._legacy is not None
        try:
            text = self._legacy_fetch(page)
        except _SessionGone as gone:
            if not self._may_renew(self._legacy.reads_ok):
                raise self._refused(page, gone) from gone
            self._renew()
            assert self._legacy is not None
            try:
                text = self._legacy_fetch(page)
            except _SessionGone as again:
                raise self._refused(page, again) from again
        self._legacy.reads_ok += 1
        self._memo[page] = text
        return text

    def _is_legacy(self) -> bool:
        return self._detected().generation == "legacy"

    # ── session end ──────────────────────────────────────────────────────────
    def end_session(self) -> bool:
        if not self._opened:
            return False
        self._opened = False
        sent = False
        try:
            if self._luci is not None:
                s = self._luci
                path = f"{LUCI}{s.stok}/admin/system?form=logout"
                if s.encrypted:
                    request = self._encrypted(s, path, "operation=write", kind="logout")
                else:
                    request = HttpRequest(
                        "POST",
                        path,
                        kind="logout",
                        json_body={"operation": "write"},
                        headers=self._headers(),
                    )
                self._send(request)
                sent = True
            elif self._legacy is not None:
                self._legacy_get("LogoutRpm.htm", kind="logout")
                sent = True
        except RouterCliError:
            return False  # best effort: the router times the session out by itself
        finally:
            self._luci = self._legacy = None
            jar = self._jar()
            if jar is not None:
                jar.clear()
        return sent

    # ── reads: info / status ─────────────────────────────────────────────────
    def info(self) -> RouterInfo:
        if self._is_legacy():
            return self._legacy_info()
        status = self._read("admin/status?form=all")
        firmware = self._try("admin/firmware?form=upgrade")
        status = status if isinstance(status, dict) else {}
        firmware = firmware if isinstance(firmware, dict) else {}
        macs: list[str] = []
        _add_mac(macs, status.get("lan_macaddr"))
        for form in ("wireless_2g", "wireless_5g"):
            radio = self._try(f"admin/wireless?form={form}")
            if isinstance(radio, dict):
                for key in ("macaddr", "bssid", "mac"):
                    _add_mac(macs, radio.get(key))
        _add_mac(macs, status.get("wan_macaddr"))
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=str(firmware.get("model") or _named(self._detected().model)),
            vendor=self.vendor,
            firmware=str(firmware.get("firmware_version") or ""),
            hardware=str(firmware.get("hardware_version") or ""),
            macs=macs,
        )

    def _legacy_info(self) -> RouterInfo:
        page = parse_status_page(self._legacy_page("StatusRpm.htm"))
        macs: list[str] = []
        for text in page.macs:
            _add_mac(macs, text)
        return RouterInfo(
            driver=self.name,
            host=self.bare_host,
            model=page.model or _named(self._detected().model),
            vendor=self.vendor,
            firmware=page.firmware,
            hardware=page.hardware,
            macs=macs,
        )

    def status(self) -> Status:
        info = self.info()
        if self._is_legacy():
            return self._legacy_status(info)
        data = self._read("admin/status?form=all")
        data = data if isinstance(data, dict) else {}
        ipv4 = self._try("admin/network?form=status_ipv4")
        ipv4 = ipv4 if isinstance(ipv4, dict) else {}

        def pick(key: str) -> Any:
            return ipv4.get(key) or data.get(key)

        wan = WanInfo(
            ipv4=_clean_ip(pick("wan_ipv4_ipaddr")),
            netmask=_clean_ip(pick("wan_ipv4_netmask")),
            gateway=_clean_ip(pick("wan_ipv4_gateway")),
            dns=[
                d
                for d in (_clean_ip(pick("wan_ipv4_pridns")), _clean_ip(pick("wan_ipv4_snddns")))
                if d
            ],
            mac=_mac_or_none(pick("wan_macaddr")),
        )
        extra: dict[str, Any] = {}
        for key in ("conn_type", "cpu_usage", "mem_usage", "wan_ipv4_conntype"):
            if data.get(key) not in (None, ""):
                extra[key] = data[key]
        wan_uptime = str(data.get("wan_ipv4_uptime", ""))
        if wan_uptime.isascii() and wan_uptime.isdigit() and len(wan_uptime) <= 12:
            extra["wan_uptime_s"] = int(wan_uptime)  # the WAN connection's, not the router's
        for key in ("access_devices_wired", "access_devices_wireless_host"):
            if isinstance(data.get(key), list):
                extra[f"{key}_count"] = len(data[key])
        return Status(
            router=info,
            wan=wan,
            lan_ip=_clean_ip(pick("lan_ipv4_ipaddr")),
            extra=extra,
        )

    def _legacy_status(self, info: RouterInfo) -> Status:
        page = parse_status_page(self._legacy_page("StatusRpm.htm"))
        wan_values = page.wan

        def at(index: int) -> Any:
            return wan_values[index] if index < len(wan_values) else None

        wan = WanInfo(
            ipv4=_clean_ip(at(2)),
            gateway=_clean_ip(at(4)),
            dns=[d for d in (_clean_ip(p) for p in str(at(11) or "").split(",")) if d],
            mac=_mac_or_none(at(1)),
        )
        lan_ip = next((ip for v in page.lan if (ip := _clean_ip(v))), None)
        return Status(router=info, wan=wan, lan_ip=lan_ip)

    def uptime_s(self) -> int | None:
        return None  # no page of these firmwares states the router's own uptime

    # ── reads: clients, leases, reservations ─────────────────────────────────
    def _dhcp_rows(self) -> list[dict[str, Any]]:
        if self._is_legacy():
            return list(parse_dhcp_page(self._legacy_page("AssignedIpAddrListRpm.htm")))
        return _list_of(self._read("admin/dhcps?form=client", "load"), "dhcp_clients", "list")

    def _reservation_rows(self) -> list[dict[str, Any]]:
        if self._is_legacy():
            return self._legacy_reservation_rows()
        return _list_of(self._read("admin/dhcps?form=reservation", "load"), "list")

    def _legacy_reservation_rows(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for number in range(1, 21):
            rows, size = parse_reservation_page(
                self._legacy_page(f"FixMapCfgRpm.htm?Page={number}")
            )
            new = [r for r in rows if r not in out]
            out += new
            if not new or size < 1 or len(rows) < size:
                break  # the last page, or one the router repeats (it clamps page numbers)
        return out

    def _stations(self) -> list[str]:
        """Legacy wireless stations' MACs (those pages have one radio)."""
        out: list[str] = []
        for number in range(1, 21):
            macs, more = parse_station_page(
                self._legacy_page(f"WlanStationRpm.htm?Page={number}"), number
            )
            out += [mac for mac in macs if _mac_or_none(mac)]
            if not more:
                break
        return out

    def devices(self) -> list[Device]:
        self._ensure_session()  # a failed login is an error, not a missing client list
        try:
            dhcp_rows = self._dhcp_rows()
        except _PageRefused:
            if self._is_legacy():
                raise  # a poll without the wired clients would mark them offline
            dhcp_rows = []  # a firmware without the client list still has its status page
        by_mac = self._devices_legacy() if self._is_legacy() else self._devices_modern()
        for row in dhcp_rows:
            mac = _mac_or_none(row.get("macaddr"))
            if mac is None:
                continue
            device = by_mac.setdefault(mac, Device(mac=mac))
            device.ip = device.ip or _clean_ip(row.get("ipaddr"))
            device.hostname = device.hostname or _name_or_none(row.get("name"))
            device.lease_expires = _expiry(_remaining_s(row.get("leasetime")))
        return list(by_mac.values())

    def _devices_legacy(self) -> dict[str, Device]:
        return {
            mac: Device(mac=mac, interface="wifi")
            for mac in (normalize_mac(m) for m in self._stations())
        }

    def _devices_modern(self) -> dict[str, Device]:
        data = self._read("admin/status?form=all")
        data = data if isinstance(data, dict) else {}
        by_mac: dict[str, Device] = {}
        for key in (
            "access_devices_wired",
            "access_devices_wireless_host",
            "access_devices_wireless_guest",
        ):
            for row in _list_of(data.get(key, [])):
                device = _client_of(row, wired=key == "access_devices_wired")
                if device is not None:
                    by_mac[device.mac] = device
        for row in self._statistics_rows():
            mac = _mac_or_none(row.get("mac"))
            if mac and mac not in by_mac:
                by_mac[mac] = Device(mac=mac, interface="wifi", band=_band(row.get("type")))
        return by_mac

    def _statistics_rows(self) -> list[dict[str, Any]]:
        """The Wi-Fi statistics: optional, and never a reason to fail ``devices``."""
        stats = self._try("admin/wireless?form=statistics", "load")
        try:
            return _list_of(stats, "list", "data") if stats else []
        except RouterError:
            return []

    def reservations(self) -> list[Reservation]:
        out: list[Reservation] = []
        for index, row in enumerate(self._reservation_rows()):
            mac = _mac_or_none(row.get("mac"))
            ip = _clean_ip(row.get("ip"))
            if mac and ip and str(row.get("enable", "on")).lower() in ("on", "1", "true"):
                name = _name_or_none(row.get("comment") or row.get("hostname"))
                out.append(Reservation(mac=mac, ip=ip, name=name, slot=str(index)))
        return out

    def leases(self) -> list[Lease]:
        reserved = {r.mac: r for r in self.reservations()}
        out: list[Lease] = []
        seen: set[str] = set()
        for row in self._dhcp_rows():
            mac, ip = _mac_or_none(row.get("macaddr")), _clean_ip(row.get("ipaddr"))
            if not mac or not ip:
                continue
            seen.add(mac)
            out.append(
                Lease(
                    mac=mac,
                    ip=ip,
                    hostname=_name_or_none(row.get("name")),
                    kind="reservation" if mac in reserved else "dynamic",
                    expires=_expiry(_remaining_s(row.get("leasetime"))),
                )
            )
        for mac, res in reserved.items():
            if mac not in seen:
                out.append(
                    Lease(mac=mac, ip=res.ip, hostname=res.name, kind="reservation", active=False)
                )
        return out

    # ── writes: static leases, modern UI only ────────────────────────────────
    def _require_modern(self, feature: str) -> None:
        if self._is_legacy():
            raise unsupported(self.name, f"{feature} on the legacy /userRpm firmware")

    def _write_request(self, params: dict[str, str]) -> HttpRequest:
        """The write, built when it is sent: the body is signed under the session of that
        moment, and the session token never appears in a plan's output."""
        self._ensure_session()
        s = self._luci
        assert s is not None
        path = f"{LUCI}{s.stok}/admin/dhcps?form=reservation"
        if s.encrypted:
            return self._encrypted(s, path, urllib.parse.urlencode(params), kind="write")
        return HttpRequest(
            "POST", path, kind="write", json_body=dict(params), headers=self._headers()
        )

    def _fresh_reservation_rows(self) -> list[dict[str, Any]]:
        self._memo.pop("admin/dhcps?form=reservation|load", None)
        return _list_of(self._read("admin/dhcps?form=reservation", "load"), "list")

    def _reservation_plan(
        self,
        summary: str,
        rows: list[dict[str, Any]],
        make: Callable[[list[dict[str, Any]]], dict[str, str] | None],
        stored: Callable[[list[dict[str, Any]]], bool],
    ) -> WritePlan:
        """Send what ``make`` builds from the table as it is *when sent*, then check the
        router's answer and read the table back (some firmware answers ``success`` to an
        insert into a full table and stores nothing)."""
        first = make(rows)
        assert first is not None
        flavour = "AES-encrypted and signed" if self._luci and self._luci.encrypted else "JSON"
        shown = ", ".join(f"{k}={v}" for k, v in first.items())

        answer: dict[str, str] = {}

        def send(transport: Transport, previous: str) -> list[HttpRequest]:
            if isinstance(transport, DryRunTransport):
                return []  # the executor is a dry run: nothing is built, nothing is sent
            params = make(self._fresh_reservation_rows())
            if params is None:
                raise RouterError(
                    what="the reservation table changed since the plan was made",
                    why="the rule to change is no longer there",
                    how="nothing was sent; run the command again",
                )
            # sent here, not returned: errors of this request must not print the session
            answer["body"] = self._send(self._write_request(params))
            return []

        def verify(transport: Transport, previous: str) -> list[HttpRequest]:
            if isinstance(transport, DryRunTransport):
                return []  # a dry run sent nothing and has no answer to check
            self._envelope(answer.get("body", ""), self._luci)  # empty or refused: an error
            if not stored(self._fresh_reservation_rows()):
                raise RouterError(
                    what="the TP-Link router answered success but the reservation table does "
                    "not show the change",
                    why="it accepts, and drops, a write that does not fit (a full table, a "
                    "form this firmware names differently)",
                    how="check the table in the web UI; this request shape is not verified",
                )
            return []

        return WritePlan(
            summary=summary,
            steps=[
                Deferred(
                    f"POST admin/dhcps?form=reservation ({flavour} when sent; the table is "
                    f"read again first): {shown}",
                    send,
                ),
                Deferred("check the router's answer and read the reservation table back", verify),
            ],
            notes=[
                "request shape taken from third-party descriptions of the web UI, not captured",
            ],
            verified=False,
        )

    def plan_reserve(self, mac: str, ip: str, name: str | None) -> WritePlan:
        self._require_modern("static leases")
        mac, ip = normalize_mac(mac), validate_ipv4(ip)
        rows = self._reservation_rows()
        existing = self._rule_for(rows, mac)
        for row in rows:
            row_mac = _mac_or_none(row.get("mac"))
            if row_mac != mac and _clean_ip(row.get("ip")) == ip:
                raise UsageError(
                    what=f"{ip} is already reserved for {row_mac}",
                    why="a TP-Link reservation table holds one MAC per address",
                    how="unreserve it first",
                )
        if (
            existing is not None
            and _clean_ip(existing.get("ip")) == ip
            and _enabled(existing)
            and (not name or _rule_name(existing) == name)
        ):
            return WritePlan(summary=f"{mac} is already reserved at {ip}; nothing to do")

        def make(table: list[dict[str, Any]]) -> dict[str, str] | None:
            for row in table:  # the table as it is now, not as it was planned
                if _mac_or_none(row.get("mac")) != mac and _clean_ip(row.get("ip")) == ip:
                    raise UsageError(
                        what=f"{ip} was reserved for {_mac_or_none(row.get('mac'))} meanwhile",
                        why="a TP-Link reservation table holds one MAC per address",
                        how="nothing was sent; unreserve it first",
                    )
            current = self._rule_for(table, mac)
            label = name if name is not None else (_rule_name(current) if current else "")
            entry = {
                "mac": _tp_mac(mac),
                "ip": ip,
                "comment": label,
                "hostname": label,
                "enable": "on",
            }
            if current is None:
                return {"operation": "insert", "new": json.dumps(entry)}
            return {
                "operation": "update",
                "key": str(current.get("mac")),
                "new": json.dumps({**current, **entry}),
                "old": json.dumps(current),
            }

        def stored(table: list[dict[str, Any]]) -> bool:
            row = self._rule_for(table, mac)
            return (
                row is not None
                and _clean_ip(row.get("ip")) == ip
                and _enabled(row)
                and (not name or _rule_name(row) == name)
            )

        labelled = f" as {name!r}" if name else ""
        if existing is None:
            summary = f"reserve {ip} for {mac}{labelled}"
        else:
            was = _clean_ip(existing.get("ip")) or "?"
            summary = f"update the reservation of {mac}: {was} -> {ip}{labelled}" + (
                "" if _enabled(existing) else " (and enable it)"
            )
        return self._reservation_plan(summary, rows, make, stored)

    def plan_unreserve(self, mac: str) -> WritePlan:
        self._require_modern("static leases")
        mac = normalize_mac(mac)
        rows = self._reservation_rows()
        row = self._rule_for(rows, mac)
        if row is None:
            raise MissingTargetError(
                what=f"{mac} has no static lease", why="", how="`router leases`"
            )

        def make(table: list[dict[str, Any]]) -> dict[str, str] | None:
            for index, candidate in enumerate(table):
                if _mac_or_none(candidate.get("mac")) == mac:
                    return {
                        "operation": "remove",
                        "key": str(candidate.get("mac")),
                        "index": str(index),
                    }
            return None

        def gone(table: list[dict[str, Any]]) -> bool:
            return self._rule_for(table, mac) is None

        return self._reservation_plan(
            f"remove the reservation of {mac} ({row.get('ip')})", rows, make, gone
        )

    @staticmethod
    def _rule_for(rows: list[dict[str, Any]], mac: str) -> dict[str, Any] | None:
        return next((r for r in rows if _mac_or_none(r.get("mac")) == mac), None)


def _enabled(rule: dict[str, Any]) -> bool:
    return str(rule.get("enable", "on")).lower() in ("on", "1", "true")


def _rule_name(rule: dict[str, Any]) -> str:
    return str(rule.get("comment") or rule.get("hostname") or "")


def _failure(envelope: dict[str, Any]) -> RouterCliError:
    """The error for a ``success: false`` answer; the lockout counters some firmware adds are
    part of the reason (they are the one thing worth knowing after a bad password)."""
    inner = envelope.get("data")
    inner = inner if isinstance(inner, dict) else {}
    code = _shown(envelope.get("errorcode") or inner.get("errorcode") or "unknown error", 60)
    counters = [
        f"{k}={_shown(inner[k], 12)}"
        for k in ("failureCount", "attemptsAllowed", "remainTime")
        if k in inner
    ]
    why = code + (f" ({', '.join(counters)})" if counters else "")
    if code.lower() in SESSION_GONE_CODES:
        return _SessionGone(
            what="the TP-Link router ended the session", why=why, how="log in again"
        )
    refusal = _Refused(what="the TP-Link router refused the request", why=why, how="")
    refusal.details = inner
    return refusal
