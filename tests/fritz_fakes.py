"""A fake FRITZ!Box: the public documents, and TR-064 SOAP with content level authentication.

The authentication arithmetic is written out here again (not imported from the driver) from
FRITZ!'s "TR-064 First Steps" chapter 10.7, so a driver that computes it wrongly fails.
Every value is synthetic (see ``tests/fixtures/fritzbox``).
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, ClassVar

from helpers import FIXTURES

from router_cli._errors import NetworkError, RouterError
from router_cli.http import HttpRequest, HttpStatusError, check_path

FRITZ = FIXTURES / "fritzbox"
BASE = "http://192.168.0.1"
SERVICE_PREFIX = "urn:dslforum-org:service:"
REALM = "F!Box SOAP-Auth"
BOX: dict[str, Any] = json.loads((FRITZ / "box.json").read_text())["services"]


def md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _text(element: ET.Element) -> dict[str, str]:
    return {_local(c.tag): (c.text or "") for c in element}


class FritzFake:
    """GETs: ``/jason_boxinfo.xml`` (port 80) and ``:49000/tr64desc.xml``. POSTs: SOAP to the
    control URLs. Every action needs the login except those in ``OPEN``."""

    OPEN: ClassVar[set[tuple[str, str]]] = {("DeviceInfo:1", "GetSecurityPort")}

    def __init__(
        self,
        user: str = "tester",
        password: str = "secret",
        protected: bool = True,
        tr064: bool = True,
        boxinfo: bool = True,
        description: str | None = None,
        boxinfo_text: str | None = None,
        web_port_down: bool = False,
    ) -> None:
        self.base_url = BASE
        self.user, self.password = user, password
        self.protected = protected
        self.tr064 = tr064
        self.boxinfo = boxinfo
        self.web_port_down = web_port_down
        self.boxinfo_text = boxinfo_text or (FRITZ / "jason_boxinfo.xml").read_text()
        self.nonce_counter = 0
        self.nonce = ""
        self.gets: list[str] = []
        self.sent: list[HttpRequest] = []
        self.calls: list[tuple[str, str, dict[str, str]]] = []
        self.client_auths: list[dict[str, str]] = []
        self.rejected_auths = 0
        self.faults: dict[tuple[str, str], int] = {}
        self.http_errors: dict[tuple[str, str], str] = {}
        # UPnP sends a SOAP fault (and the Unauthenticated challenge) with HTTP 500: like the
        # real transport, the body reaches the driver only when the request asked to keep it
        self.faults_as_http_500 = False
        self.overrides: dict[tuple[str, str], Any] = {}
        description = description or (FRITZ / "tr64desc.xml").read_text()
        self.description = description
        self.controls: dict[str, str] = {}
        for service in ET.fromstring(description).iter():
            if _local(service.tag) == "service":
                values = _text(service)
                self.controls[values["controlURL"]] = values["serviceType"][len(SERVICE_PREFIX) :]

    # ── GET ──────────────────────────────────────────────────────────────────
    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        if path == "/jason_boxinfo.xml":
            if self.web_port_down:
                raise NetworkError(what=f"could not reach {BASE}", why="connection refused", how="")
            if not self.boxinfo:
                raise RouterError(what="GET /jason_boxinfo.xml answered HTTP 404", why="", how="")
            return self.boxinfo_text
        if path == ":49000/tr64desc.xml":
            if not self.tr064:
                raise NetworkError(what=f"could not reach {BASE}", why="connection refused", how="")
            return self.description
        raise RouterError(what=f"GET {path} answered HTTP 404", why="Not Found", how="")

    # ── SOAP ─────────────────────────────────────────────────────────────────
    def _new_nonce(self) -> str:
        self.nonce_counter += 1
        self.nonce = f"{self.nonce_counter:016X}"
        return self.nonce

    def forget_nonce(self) -> None:
        """The box no longer knows the nonce it last handed out (a client that went quiet)."""
        self._new_nonce()

    @staticmethod
    def _wrap(header: str, body: str) -> str:
        return (
            '<?xml version="1.0"?>'
            f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
            f"<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
        )

    def _challenge(self, status: str, tag: str, fault: bool) -> str:
        header = (
            f'<h:{tag} xmlns:h="http://soap-authentication.org/digest/2001/10/" '
            's:mustUnderstand="1">'
            f"<Status>{status}</Status><Nonce>{self._new_nonce()}</Nonce><Realm>{REALM}</Realm>"
            f"</h:{tag}>"
        )
        body = (
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
            '<detail><UPnPError xmlns="urn:dslforum-org:control-1-0"><errorCode>503</errorCode>'
            "<errorDescription>Auth. failed</errorDescription></UPnPError></detail></s:Fault>"
            if fault
            else ""
        )
        return self._wrap(header, body)

    def send(self, request: HttpRequest) -> str:
        text = self._answer(request)
        if self.faults_as_http_500 and "<s:Fault>" in text:
            raise HttpStatusError(
                what=f"POST {BASE}{request.path} answered HTTP 500",
                why="Internal Server Error",
                how="",
                status=500,
                body=text if request.keep_error_body else "",
            )
        return text

    def _answer(self, request: HttpRequest) -> str:
        self.sent.append(request)
        assert request.method == "POST" and request.kind == "read"
        assert request.content_type == 'text/xml; charset="utf-8"'
        path = request.path
        assert path.startswith(":49000/"), path
        service = self.controls[path[len(":49000") :]]
        soap_action = dict(request.headers)["SOAPAction"]
        root = ET.fromstring(request.body().decode())
        header = next((e for e in root if _local(e.tag) == "Header"), None)
        body = next(e for e in root if _local(e.tag) == "Body")
        call = next(iter(body))
        action = _local(call.tag)
        assert soap_action == f'"{SERVICE_PREFIX}{service}#{action}"'
        args = _text(call)
        self.calls.append((service, action, args))
        if (service, action) in self.http_errors:
            raise RouterError(
                what=f"POST {BASE}{path} answered HTTP {self.http_errors[service, action]}",
                why="",
                how="",
            )
        open_action = not self.protected or (service, action) in self.OPEN
        if not open_action:
            refused = self._check_auth(header)
            if refused is not None:
                return refused
        reply = self._reply(service, action, args)
        return self._wrap("" if open_action else self._next_challenge(), reply)

    def _check_auth(self, header: ET.Element | None) -> str | None:
        """None when the request carries a good ClientAuth, else the Challenge to answer with."""
        children = list(header) if header is not None else []
        auth = next((_text(h) for h in children if _local(h.tag) == "ClientAuth"), None)
        if auth is None:
            return self._challenge("Unauthenticated", "Challenge", fault=True)
        self.client_auths.append(auth)
        expected = md5(f"{md5(f'{self.user}:{REALM}:{self.password}')}:{self.nonce}")
        good = (
            auth["UserID"] == self.user
            and auth["Nonce"] == self.nonce
            and auth["Realm"] == REALM
            and auth["Auth"] == expected
        )
        if good:
            return None
        self.rejected_auths += 1
        return self._challenge("Unauthenticated", "Challenge", fault=True)

    def _next_challenge(self) -> str:
        return (
            '<h:NextChallenge xmlns:h="http://soap-authentication.org/digest/2001/10/" '
            f's:mustUnderstand="1"><Status>Authenticated</Status><Nonce>{self._new_nonce()}</Nonce>'
            f"<Realm>{REALM}</Realm></h:NextChallenge>"
        )

    def _reply(self, service: str, action: str, args: dict[str, str]) -> str:
        if (service, action) in self.faults:
            code = self.faults[service, action]
            return (
                "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>"
                f'<detail><UPnPError xmlns="urn:dslforum-org:control-1-0"><errorCode>{code}'
                "</errorCode><errorDescription>fault</errorDescription></UPnPError></detail>"
                "</s:Fault>"
            )
        data = (
            self.overrides[service, action]
            if (service, action) in self.overrides
            else BOX[service][action]
        )
        if isinstance(data, list):
            data = data[int(next(iter(args.values())))]
        values = "".join(f"<{k}>{v}</{k}>" for k, v in data.items())
        return (
            f'<u:{action}Response xmlns:u="{SERVICE_PREFIX}{service}">{values}</u:{action}Response>'
        )


def fixture_text(name: str) -> str:
    return Path(FRITZ / name).read_text()
