"""A host that serves fixed pages, for OpenWrt's probe: the landing page ``/`` and whatever
else the test lists (LuCI's own login page at ``/cgi-bin/luci/``). A page may be an error to
raise instead (what ``HttpTransport`` raises for an HTTP error status). Any other path answers
HTTP 404, like a real web server. ``asked`` records the paths; a probe never sends."""

from __future__ import annotations

from router_cli._errors import RouterError
from router_cli.http import HttpRequest, HttpStatusError, check_path

BASE = "http://192.0.2.1"


def http_error(path: str, status: int, headers: tuple[tuple[str, str], ...] = ()) -> RouterError:
    # the words and the kept status/headers HttpTransport puts in its error
    return HttpStatusError(
        what=f"GET {BASE}{path} answered HTTP {status}",
        why="Forbidden" if status == 403 else "Not Found",
        how="check the host and driver (`router detect`)",
        status=status,
        headers=headers,
    )


def luci_login_required(path: str = "/cgi-bin/luci/") -> RouterError:
    """What LuCI answers a request that has no session: 403 with ``X-LuCI-Login-Required``."""
    return http_error(path, 403, (("X-LuCI-Login-Required", "yes"), ("Content-Type", "text/html")))


class PagesHost:
    base_url = BASE

    def __init__(self, pages: dict[str, str | Exception]) -> None:
        self.pages = pages
        self.asked: list[str] = []

    def get(self, path: str) -> str:
        check_path(path)
        self.asked.append(path)
        page = self.pages.get(path)
        if page is None:
            raise http_error(path, 404)
        if isinstance(page, Exception):
            raise page
        return page

    def send(self, request: HttpRequest) -> str:
        raise AssertionError(f"a probe must be GET-only, sent {request.method} {request.path}")
