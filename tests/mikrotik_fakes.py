"""A synthetic RouterOS 7 for the tests: the WebFig landing page, and a REST API that checks
HTTP Basic credentials and keeps its tables in memory, so a write plan can be executed and its
effect read back. Tables come from ``tests/fixtures/mikrotik`` (every value a string, like the
real API's; every MAC ``02:00:00:*``, every address private)."""

from __future__ import annotations

import base64
import copy
import json
from typing import Any

from helpers import FIXTURES

from router_cli._errors import RouterError
from router_cli.http import HttpRequest, check_path

MIKROTIK = FIXTURES / "mikrotik"
BASE = "https://10.7.0.1"


def tables(legacy_wireless: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((MIKROTIK / "rest.json").read_text())
    if legacy_wireless:
        overlay = json.loads((MIKROTIK / "legacy_wireless.json").read_text())
        for path in overlay["remove"]:
            del data[path]
        data.update(overlay["add"])
    return data


def _http_error(request: HttpRequest, code: int, reason: str) -> RouterError:
    # the same words HttpTransport puts in its error
    return RouterError(
        what=f"{request.method} {BASE}{request.path} answered HTTP {code}", why=reason
    )


class RouterOSFake:
    """``get`` serves the landing page; ``send`` is the REST API."""

    def __init__(
        self,
        data: dict[str, Any] | None = None,
        user: str = "admin",
        password: str = "secret",
        rest_enabled: bool = True,
        forbidden: frozenset[str] = frozenset(),
    ) -> None:
        self.base_url = BASE
        self.data = copy.deepcopy(data if data is not None else tables())
        self.expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.rest_enabled = rest_enabled
        self.forbidden = forbidden  # menus a proxy or policy answers 403 for
        self.sent: list[HttpRequest] = []
        self.gets: list[str] = []
        self.next_id = 0x100

    def get(self, path: str) -> str:
        check_path(path)
        self.gets.append(path)
        if path == "/":
            return (MIKROTIK / "index.html").read_text()
        raise _http_error(HttpRequest("GET", path), 401, "Unauthorized")

    def send(self, request: HttpRequest) -> str:
        self.sent.append(request)
        if request.method == "GET":
            check_path(request.path, allow_logout=request.kind == "logout")
        if not self.rest_enabled:
            raise _http_error(request, 403, "Forbidden")
        if dict(request.headers).get("Authorization") != self.expected:
            raise _http_error(request, 401, "Unauthorized")
        if not request.path.startswith("/rest/"):
            raise _http_error(request, 404, "Not Found")
        path, _, query = request.path[len("/rest/") :].partition("?")
        menu, record = self._split(path)
        if menu in self.forbidden:
            raise _http_error(request, 403, "Forbidden")
        if request.method == "GET":
            return self._read(request, menu, record, query)
        if request.kind != "write":
            raise AssertionError(f"{request.method} {request.path} must be a write")
        return self._write(request, menu, record)

    def _read(self, request: HttpRequest, menu: str, record: str | None, query: str) -> str:
        if menu not in self.data:
            raise _http_error(request, 400, "Bad Request")
        rows = self.data[menu]
        if record is not None:
            return self._record(request, rows, record)
        if query and isinstance(rows, list):  # `?key=value`: every pair must match
            wanted = dict(pair.split("=", 1) for pair in query.split("&"))
            rows = [r for r in rows if all(r.get(k) == v for k, v in wanted.items())]
        return json.dumps(rows)

    @staticmethod
    def _record(request: HttpRequest, rows: Any, record: str) -> str:
        """One record by id, as an object."""
        found = [r for r in rows if r.get(".id") == record] if isinstance(rows, list) else []
        if not found:
            raise _http_error(request, 404, "Not Found")
        return json.dumps(found[0])

    def _write(self, request: HttpRequest, menu: str, record: str | None) -> str:
        if request.method in ("PUT", "PATCH") or record == "make-static":
            self._require_json(request)
        if record == "make-static":
            return self._make_static(request, menu)
        if request.method == "PUT":
            row = {".id": f"*{self.next_id:X}", "dynamic": "false", "disabled": "false"}
            self.next_id += 1
            row.update({k: str(v) for k, v in request.json_body.items()})
            self.data[menu].append(row)
            return json.dumps(row)
        rows: list[dict[str, str]] = self.data[menu]
        found = [r for r in rows if r[".id"] == record]
        if not found:
            raise _http_error(request, 404, "Not Found")
        if request.method == "PATCH":
            found[0].update({k: str(v) for k, v in request.json_body.items()})
            return json.dumps(found[0])
        assert request.method == "DELETE"
        rows.remove(found[0])
        return ""

    def _make_static(self, request: HttpRequest, menu: str) -> str:
        found = [r for r in self.data[menu] if r[".id"] == request.json_body["numbers"]]
        if not found:
            raise _http_error(request, 400, "Bad Request")
        found[0]["dynamic"] = "false"
        return "[]"

    def _split(self, rest: str) -> tuple[str, str | None]:
        for menu in sorted(self.data, key=len, reverse=True):  # the longest menu wins
            if rest == menu:
                return menu, None
            if rest.startswith(menu + "/"):
                return menu, rest[len(menu) + 1 :]
        return rest, None

    @staticmethod
    def _require_json(request: HttpRequest) -> None:
        if request.content_type != "application/json":
            raise _http_error(request, 415, "Unsupported Media Type")

    def writes(self) -> list[HttpRequest]:
        return [r for r in self.sent if r.kind == "write"]
