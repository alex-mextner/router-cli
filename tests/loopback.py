"""A throwaway HTTP server on 127.0.0.1 for the few tests that need real HTTP: cookies, request
headers, a gateway that hangs up mid-answer. No LAN, no router, no internet."""

from __future__ import annotations

import http.server
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest


@contextmanager
def serving(
    handler: type[http.server.BaseHTTPRequestHandler],
    state: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[str]:
    """Serve ``handler`` (it finds ``state`` on ``self.server.state``) and yield the base URL."""
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.state = state  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
