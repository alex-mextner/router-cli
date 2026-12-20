"""A stored login belongs to ONE driver family: it must not be tried on another driver's box."""

from __future__ import annotations

import argparse

from router_cli import credentials
from router_cli.commands import _common

MAC = "02:00:00:00:00:01"


def test_a_login_stored_for_one_driver_is_not_tried_on_another() -> None:
    """A hand-edited entry or a firmware swap can leave a MAC's login naming a driver that is
    not the one that answers; a few bad logins lock some replacement boxes out of their page."""
    credentials.store(MAC, "ubee_evw32c", "admin", "old-ubee-password")
    saved = credentials.entry(MAC)
    args = argparse.Namespace(user=None)
    assert _common.resolve_user(args, saved, "ubee_evw32c") == "admin"
    # another driver gets its own default user, not the stored entry's
    assert _common.resolve_user(args, saved, "openwrt") == "root"
    # not even when the old user name is typed again
    assert credentials.password_for(MAC, "openwrt", "admin") is None
    assert credentials.password_for(MAC, "ubee_evw32c", "admin") == "old-ubee-password"
    # an alias in a hand-written file still names its driver; an entry naming none is anyone's
    data = credentials.load_file()
    data["routers"][MAC]["driver"] = "ubee"
    credentials.save_file(data)
    assert credentials.password_for(MAC, "ubee_evw32c", "admin") == "old-ubee-password"
    data["routers"][MAC].pop("driver")
    credentials.save_file(data)
    assert credentials.password_for(MAC, "openwrt", "admin") == "old-ubee-password"
