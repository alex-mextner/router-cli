"""credentials.json keeps one entry per HOST: it must not be tried on another device's driver."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from router_cli import credentials
from router_cli.commands import _common


def test_credentials_saved_for_the_old_gateway_are_not_tried_on_the_new_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a gateway swap the entry for the address describes the old box, and a few bad
    logins lock some replacement boxes out of their own admin page."""
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    credentials.store("http://192.168.0.1", "ubee_evw32c", "admin", "old-ubee-password")
    args = argparse.Namespace(user=None)
    assert _common.resolve_user(args, "http://192.168.0.1", "ubee_evw32c") == "admin"
    # another driver gets its own default user, not the stale entry's
    assert _common.resolve_user(args, "http://192.168.0.1", "openwrt") == "root"
    # not even when the old user name is typed again
    assert credentials.password_for("192.168.0.1", "openwrt", "admin") is None
    assert credentials.password_for("192.168.0.1", "ubee_evw32c", "admin") == "old-ubee-password"
    # an alias in a hand-written file still names its driver; an entry naming none is anyone's
    saved = credentials.load_file()
    saved["routers"]["192.168.0.1"]["driver"] = "ubee"
    credentials.save_file(saved)
    assert credentials.password_for("192.168.0.1", "ubee_evw32c", "admin") == "old-ubee-password"
    saved["routers"]["192.168.0.1"].pop("driver")
    credentials.save_file(saved)
    assert credentials.password_for("192.168.0.1", "openwrt", "admin") == "old-ubee-password"
