"""Every test starts on an EMPTY fake LAN with private config / data / cache directories:
no test can reach a real network, nor read or write the owner's ``credentials.json`` or
inventory. A test that needs routers adds them to the ``fakelan`` fixture."""

from __future__ import annotations

from pathlib import Path

import pytest
from fakelan import FakeLan

from router_cli import credentials, routers
from router_cli.lan import world


@pytest.fixture(autouse=True)
def fakelan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeLan:
    private = tmp_path / "_private"
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(private / "config"))
    monkeypatch.setenv("ROUTER_CLI_DATA_DIR", str(private / "data"))
    monkeypatch.setenv("ROUTER_CLI_CACHE_DIR", str(private / "cache"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(private / "data" / "inventory.sqlite3"))
    for name in ("HOST", "DRIVER", "USER", "KEEP_SESSION"):
        monkeypatch.delenv(f"ROUTER_CLI_{name}", raising=False)
    # the OS keyring is the user's: a test never reads, writes or deletes in it
    monkeypatch.setattr(credentials, "keyring_stores", lambda: [])
    fake = FakeLan()
    monkeypatch.setattr(world, "WORLD", fake)
    monkeypatch.setattr(routers, "_HEALED", set())
    return fake
