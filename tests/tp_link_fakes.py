"""Synthetic TP-Link routers for the tests: the encrypted-LuCI web UI (both flavours) and the
legacy ``/userRpm`` UI, as a server that really checks what the driver sends.

The LuCI fakes hold throwaway RSA keys (generated from a fixed seed when this module is
imported, used nowhere else) and do the router's half of the handshake: decrypt the
RSA-encrypted password and signature, check the MD5 and the request counter, decrypt the AES
body and answer encrypted. A driver that mis-signs, mis-counts or mis-encrypts is refused, as
the router would. No network, no device.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import random
import re
import urllib.parse
from collections.abc import Callable
from http.cookiejar import Cookie, CookieJar
from pathlib import Path
from typing import Any

from router_cli._errors import RouterError
from router_cli.drivers.tp_link_crypto import aes_decrypt_b64, aes_encrypt_b64
from router_cli.http import HttpRequest, check_path

DIR = Path(__file__).parent / "fixtures" / "tp_link"
BASE = "http://192.168.0.1"
MODERN: dict[str, Any] = json.loads((DIR / "modern.json").read_text())
E = 0x10001
SEQ = 1000
TEST_LOGIN = "fixture-admin-pw"


def _is_prime(n: int, rnd: random.Random) -> bool:
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(24):
        x = pow(rnd.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _keypair(bits: int, rnd: random.Random) -> tuple[int, int]:
    """(modulus, private exponent) of a throwaway RSA key."""
    while True:
        primes: list[int] = []
        while len(primes) < 2:
            candidate = rnd.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if _is_prime(candidate, rnd):
                primes.append(candidate)
        p, q = primes
        if p != q and (p * q).bit_length() == bits and (p - 1) * (q - 1) % E:
            return p * q, pow(E, -1, (p - 1) * (q - 1))


_RND = random.Random(20261220)
PWD_N, PWD_D = _keypair(1024, _RND)  # the key the password is encrypted with
SIGN_N, SIGN_D = _keypair(512, _RND)  # the key requests are signed with


def page(name: str) -> str:
    return (DIR / name).read_text(encoding="utf-8")


def rsa_decrypt(hex_block: str, n: int, d: int) -> bytes:
    size = (n.bit_length() + 7) // 8
    block = pow(int(hex_block, 16), d, n).to_bytes(size, "big")
    assert block[:2] == b"\x00\x02", "not PKCS#1 v1.5 type 2 padding"
    return block[block.index(b"\x00", 2) + 1 :]


def cookie(name: str, value: str, domain: str = "192.168.0.1") -> Cookie:
    """A session cookie as a router's ``Set-Cookie`` leaves it in the transport's jar."""
    return Cookie(
        version=0,
        name=name,
        value=value,
        port=None,
        port_specified=False,
        domain=domain,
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


def http_error(code: int, path: str) -> RouterError:
    return RouterError(what=f"GET {BASE}{path} answered HTTP {code}", why="", how="")


class LuciFake:
    """The encrypted-LuCI web UI. ``aes=False`` is the RSA-only flavour (no ``form=auth``)."""

    def __init__(
        self,
        *,
        aes: bool = True,
        login: str = TEST_LOGIN,
        user: str = "admin",
        root: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> None:
        self.base_url = BASE
        self.aes = aes
        self.login_pw = login
        self.user = user
        self.root = page("index.html") if root is None else root
        self.data = copy.deepcopy(MODERN if data is None else data)
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []
        self.logins = 0
        self.reads: list[str] = []
        self.writes: list[dict[str, str]] = []
        self.logouts = 0
        self.stok = ""
        self.generation = 0
        self.aes_key = ""
        self.aes_iv = ""
        self.expire_after: int | None = None  # forget the session after this many reads
        self.served = 0
        # how `login?form=auth` answers: ok, or see _auth(); the RSA-only flavour has no such form
        self.auth_mode = "ok" if aes else "http404"
        self.auth_answer: dict[str, Any] | None = None  # the data `form=auth` answers instead
        self.sign_key: list[str] | None = None  # the key `form=auth` offers, not the real one
        self.deny_forms: set[str] = set()  # pages the router answers HTTP 403 for, session or not
        self.write_mode = "apply"  # apply | reject (success: false) | drop (success, not stored)
        self.expire_status = 403  # what a dropped session is answered with ...
        self.expire_code = ""  # ... or, if set, a success:false answer carrying this errorcode
        self.plain_success = False  # answer reads with an unencrypted success (a stand-in router)
        self.lock_seconds = 0  # a locked login: every attempt is refused with this remainTime
        self.lock_code = ""  # ... or, with no countdown, with this error code
        self.login_http_status = 0  # the login POST itself fails with this HTTP status
        self.empty_write_answer = False  # a live write answered with an empty body
        self.before_write: Callable[[], None] | None = None  # another admin's edit, mid-write
        self.cookies = CookieJar()  # HttpTransport.cookies: the login's Set-Cookie lands here
        self.sets_cookie = True  # the login answer carries `Set-Cookie: sysauth=<stok>` ...
        self.needs_cookie = True  # ... and a session without it is refused

    # ── GET ──────────────────────────────────────────────────────────────────
    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        if path == "/":
            return self.root
        if path == "/webpages/login.html":
            return page("index.html")
        raise http_error(404, path)

    # ── POST ─────────────────────────────────────────────────────────────────
    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        match = re.fullmatch(
            r"/cgi-bin/luci/;stok=([0-9a-f]*)/(.+?)(?:&operation=(\w+))?", request.path
        )
        assert match, request.path
        stok, form, operation = match.groups()
        if form == "login?form=keys":
            return self._ok({"password": [format(PWD_N, "x"), "10001"]})
        if form == "login?form=auth":
            return self._auth(request)
        if form == "login?form=login":
            return self._login(request)
        return self._authenticated(request, stok, form, operation)

    def _auth(self, request: HttpRequest) -> str:
        mode = self.auth_mode
        if mode == "http404":
            raise http_error(404, request.path)
        if mode == "http500":
            raise http_error(500, request.path)
        if mode == "html":
            return "<html>maintenance</html>"
        if mode == "refused":
            return json.dumps({"success": False, "errorcode": "no such form"})
        if mode == "list":
            return self._ok(["not", "an", "object"])
        if mode == "empty-list":  # LuCI writes an empty table as []
            return self._ok([])
        if mode == "busy":
            return json.dumps({"success": False, "errorcode": "busy"})
        if mode == "empty":
            return self._ok({})
        if self.auth_answer is not None:
            return self._ok(self.auth_answer)
        if self.sign_key is not None:
            return self._ok({"key": self.sign_key, "seq": SEQ})
        if mode == "partial":
            return self._ok({"key": [format(SIGN_N, "x"), "10001"]})
        return self._ok({"key": [format(SIGN_N, "x"), "10001"], "seq": SEQ})

    def _ok(self, data: Any, *, encrypt: bool = False) -> str:
        envelope = json.dumps({"success": True, "data": data})
        if encrypt:
            return json.dumps({"data": aes_encrypt_b64(self.aes_key, self.aes_iv, envelope)})
        return envelope

    def _unseal(self, request: HttpRequest, *, login: bool) -> tuple[dict[str, str], bool]:
        """(the decrypted body, whether the signature's MD5 is the one of this account)."""
        fields = dict(request.fields)
        sign_hex, data = fields["sign"], fields["data"]
        size = (SIGN_N.bit_length() + 7) // 8 * 2
        text = "".join(
            rsa_decrypt(sign_hex[i : i + size], SIGN_N, SIGN_D).decode()
            for i in range(0, len(sign_hex), size)
        )
        sign = dict(urllib.parse.parse_qsl(text))
        if login:
            self.aes_key, self.aes_iv = sign["k"], sign["i"]
            assert len(self.aes_key) == 16 and len(self.aes_iv) == 16
        hash_ok = sign["h"] == hashlib.md5((self.user + self.login_pw).encode()).hexdigest()
        assert hash_ok or login, "a signed request carries the account's MD5"
        assert int(sign["s"]) == SEQ + len(data), "request counter is seq + len(encrypted body)"
        plain = aes_decrypt_b64(self.aes_key, self.aes_iv, data)
        return dict(urllib.parse.parse_qsl(plain)), hash_ok

    def _login(self, request: HttpRequest) -> str:
        self.logins += 1
        if self.login_http_status:
            raise http_error(self.login_http_status, request.path)
        if self.lock_code:
            return json.dumps({"success": False, "errorcode": self.lock_code})
        if self.lock_seconds:
            return json.dumps(
                {
                    "success": False,
                    "errorcode": "exceeded max attempts",
                    "data": {"errorcode": "", "remainTime": self.lock_seconds},
                }
            )
        if self.aes:
            params, hash_ok = self._unseal(request, login=True)
        else:
            params, hash_ok = dict(request.fields), True
        assert params["operation"] == "login"
        given = rsa_decrypt(params["password"], PWD_N, PWD_D).decode()
        if given != self.login_pw or not hash_ok:
            return json.dumps(
                {
                    "success": False,
                    "errorcode": "login failed",
                    "data": {"errorcode": "", "failureCount": 1, "attemptsAllowed": 9},
                }
            )
        self.generation += 1
        self.stok = f"{self.generation:02d}" + "ab" * 15
        if self.sets_cookie:
            self.cookies.set_cookie(cookie("sysauth", self.stok))
        return self._ok({"stok": self.stok}, encrypt=self.aes)

    def _sealed(self, envelope: dict[str, Any]) -> str:
        if self.aes:
            return json.dumps(
                {"data": aes_encrypt_b64(self.aes_key, self.aes_iv, json.dumps(envelope))}
            )
        return json.dumps(envelope)

    def _apply(self, form: str, params: dict[str, str]) -> None:
        rows: list[dict[str, Any]] = self.data[form]
        if params["operation"] == "insert":
            rows.append(json.loads(params["new"]))
        elif params["operation"] == "update":
            old = json.loads(params["old"])
            rows[rows.index(old)] = json.loads(params["new"])
        elif params["operation"] == "remove":
            del rows[int(params["index"])]

    def _session_refused(self, form: str, stok: str, request: HttpRequest) -> str | None:
        """None while the session is good; else the answer a router gives when it is not."""
        if form in self.deny_forms or not self.stok or stok != self.stok:
            raise http_error(403, request.path)
        if self.needs_cookie and not any(
            c.name == "sysauth" and c.value == self.stok for c in self.cookies
        ):
            raise http_error(403, request.path)
        if self.expire_after is None or self.served < self.expire_after:
            return None
        self.stok = ""
        self.expire_after = None
        if self.expire_code:
            return self._sealed({"success": False, "errorcode": self.expire_code})
        raise http_error(self.expire_status, request.path)

    def _authenticated(
        self, request: HttpRequest, stok: str, form: str, operation: str | None
    ) -> str:
        if request.kind == "logout":
            self.logouts += 1
            self.stok = ""
            return self._ok([], encrypt=self.aes)
        refused = self._session_refused(form, stok, request)
        if refused is not None:
            return refused
        self.served += 1
        if self.aes:
            assert request.fields and {k for k, _ in request.fields} == {"sign", "data"}
            params, _ = self._unseal(request, login=False)
        else:
            assert isinstance(request.json_body, dict)
            params = dict(request.json_body)
        if request.kind == "write":
            return self._write(form, params, operation)
        assert params["operation"] == operation
        self.reads.append(form)
        if form not in self.data:
            return json.dumps({"success": False, "errorcode": "no such form"})
        return self._ok(self.data[form], encrypt=self.aes and not self.plain_success)

    def _write(self, form: str, params: dict[str, str], operation: str | None) -> str:
        assert operation is None, "a write names its operation in the body only"
        self.writes.append(params)
        if self.before_write is not None:
            self.before_write()
        if self.write_mode == "reject":
            return self._sealed({"success": False, "errorcode": "invalid parameters"})
        if self.write_mode == "apply":
            self._apply(form, params)
        return "" if self.empty_write_answer else self._ok([], encrypt=self.aes)


class LegacyFake:
    """The legacy ``/userRpm`` UI: cookie auth, a 16-letter path token, JavaScript-array pages."""

    TOKEN = "ABCDEFGHIJKLMNOP"

    def __init__(self, *, login: str = TEST_LOGIN, user: str = "admin") -> None:
        self.base_url = BASE
        self.cookies = CookieJar()  # what HttpTransport.cookies is: the driver seeds it
        self.login_pw = login
        self.user = user
        self.login_answer: str | None = None
        self.root = page("legacy/root.html")
        self.pages: dict[str, str] = {
            name: page(f"legacy/{name}")
            for name in (
                "StatusRpm.htm",
                "WlanStationRpm.htm",
                "AssignedIpAddrListRpm.htm",
                "FixMapCfgRpm.htm",
            )
        }
        self.gets: list[str] = []
        self.get_cookies: list[int] = []  # how many cookies each GET carried
        self.sent: list[HttpRequest] = []
        self.logins = 0
        self.logouts = 0
        self.expire_next = False  # the router drops the session at the next page request ...
        self.dead = False  # ... and refuses it until the next login

    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        self.get_cookies.append(len(list(self.cookies)))
        if path == "/":
            return self.root
        raise http_error(404, path)

    def _cookie_ok(self, request: HttpRequest) -> bool:
        assert "Cookie" not in dict(request.headers), "the credential belongs in the cookie jar"
        values = [c.value for c in self.cookies if c.name == "Authorization" and c.value]
        assert all(c.domain == "192.168.0.1" for c in self.cookies), "scoped to the router's host"
        value = urllib.parse.unquote(values[0]) if values else ""
        digest = hashlib.md5(self.login_pw.encode()).hexdigest()
        expected = "Basic " + base64.b64encode(f"{self.user}:{digest}".encode()).decode()
        return value == expected

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        if request.path.startswith("/userRpm/LoginRpm.htm"):
            self.logins += 1
            if not self._cookie_ok(request):
                raise http_error(401, request.path)
            self.dead = False
            return self.login_answer or page("legacy/login_ok.html")
        prefix = f"/{self.TOKEN}/userRpm/"
        if not request.path.startswith(prefix) or not self._cookie_ok(request):
            raise http_error(401, request.path)
        name = request.path.removeprefix(prefix)
        if name == "LogoutRpm.htm":
            self.logouts += 1
            assert request.kind == "logout"
            return ""
        if self.expire_next:
            self.expire_next, self.dead = False, True
        if self.dead:
            raise http_error(401, request.path)
        referer = dict(request.headers)["Referer"]
        assert referer.startswith(BASE + "/") and self.TOKEN not in referer, "no token in Referer"
        return self.pages.get(name, self.pages.get(name.split("?")[0], ""))
