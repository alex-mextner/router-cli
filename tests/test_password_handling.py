"""Where a stored password may go, and what it takes to change it:

- a typed ``http://`` never beats the https endpoint a stored login pinned (the password would
  travel in the clear) unless ``--allow-downgrade`` says so out loud;
- ``login --check`` sends a stored password only to a box that GET-only detection names, never to
  one that timed out or answered as nothing known;
- a stale entry is named in the refusal; a changed admin password also replaces the keyring's.
"""

from __future__ import annotations

import io
import json
import os
import stat
from pathlib import Path

import pytest
from fakelan import FakeLan
from helpers import UbusFake
from huawei_fakes import HuaweiFake

from router_cli import addresses, cli, credentials, durable
from router_cli._errors import NetworkError
from router_cli.commands import doctor
from router_cli.lan import sweep
from router_cli.lan.world import World

HOST = "192.168.0.1"
MAC = "02:00:00:00:01:01"
CLEAR = "plain-http-must-not-see-this"


@pytest.fixture
def huawei(monkeypatch: pytest.MonkeyPatch, fakelan: FakeLan) -> HuaweiFake:
    fake = HuaweiFake()
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    monkeypatch.setattr(doctor, "default_gateway", lambda: "")
    return fake


@pytest.fixture
def pinned(huawei: HuaweiFake) -> HuaweiFake:
    """The Huawei's login was made over https and stored with its pin."""
    credentials.store(MAC, "huawei_hg8xxx", "root", "secret", scheme="https")
    return huawei


# ── P2-1: a typed scheme never beats a stored https pin ──────────────────────
@pytest.mark.parametrize(
    ("how", "scheme"),
    [("--host", "http"), ("ROUTER_CLI_HOST", "http"), ("--host", "HTTP"), ("--host", "Http")],
)
def test_a_typed_http_address_does_not_send_the_stored_password_in_clear(
    pinned: HuaweiFake,
    how: str,
    scheme: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = ["status"]
    if how == "--host":
        argv += ["--host", f"{scheme}://{HOST}"]
    else:
        monkeypatch.setenv("ROUTER_CLI_HOST", f"{scheme}://{HOST}")
    assert cli.main(argv) != 0
    err = capsys.readouterr().err
    assert pinned.sent == [] and pinned.logins == 0  # no request carried the password
    assert f"https://{HOST}" in err and f"http://{HOST}" in err  # the pin and the override
    assert "--allow-downgrade" in err and "secret" not in err


def test_allow_downgrade_is_the_loud_opt_in(
    pinned: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["status", "--host", f"http://{HOST}", "--allow-downgrade"])
    err = capsys.readouterr().err
    assert pinned.logins == 1  # the user asked for it: the stored password goes over http
    assert "downgrade" in err and f"http://{HOST}" in err


def test_a_bare_port_or_address_keeps_the_pinned_scheme(
    pinned: HuaweiFake, fakelan: FakeLan
) -> None:
    cli.main(["status", "--host", HOST])
    assert fakelan.bases and all(b.startswith("https://") for b in fakelan.bases)


@pytest.mark.parametrize("scheme", ["http", "HTTP"])
def test_login_check_does_not_send_the_stored_password_to_a_typed_http_address(
    pinned: HuaweiFake, scheme: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["login", "--check", "--host", f"{scheme}://{HOST}"]) != 0
    err = capsys.readouterr().err
    assert pinned.sent == []
    assert "--allow-downgrade" in err


def test_login_list_check_uses_the_pinned_endpoint_only(
    pinned: HuaweiFake, fakelan: FakeLan
) -> None:
    cli.main(["login", "--list", "--check"])
    assert fakelan.bases and all(b.startswith("https://") for b in fakelan.bases)


def test_status_all_uses_the_pinned_endpoint_only(pinned: HuaweiFake, fakelan: FakeLan) -> None:
    cli.main(["status", "--all"])
    assert fakelan.bases and all(b.startswith("https://") for b in fakelan.bases)


# ── P2-2: login --check needs detection to name the box ──────────────────────
class Silent:
    """A box whose GET-only probes name no driver (a timeout, or a page nothing knows) but whose
    ubus endpoint would take a login, and locks it after 3 wrong ones like a Huawei does."""

    def __init__(self, error: NetworkError | None = None) -> None:
        self.base_url = f"http://{HOST}"
        self.error = error
        self.sent: list[object] = []

    def get(self, path: str) -> str:
        if self.error:
            raise self.error
        return "<html>nothing a driver knows</html>"

    def send(self, request: object) -> str:
        self.sent.append(request)
        return '{"jsonrpc": "2.0", "id": 1, "result": [6]}'  # access denied: a wrong password

    @property
    def attempts(self) -> int:
        return len(self.sent)


@pytest.fixture(params=["timeout", "unknown"])
def unidentifiable(request: pytest.FixtureRequest, fakelan: FakeLan) -> Silent:
    error = (
        NetworkError(what="could not reach the page", why="timed out", how="")
        if request.param == "timeout"
        else None
    )
    box = Silent(error)
    fakelan.add(HOST, MAC, box)  # type: ignore[arg-type]
    fakelan.gateway_ip = HOST
    credentials.store(MAC, "openwrt", "root", "secret")
    return box


def test_login_check_sends_no_login_to_a_box_detection_cannot_name(
    unidentifiable: Silent, capsys: pytest.CaptureFixture[str]
) -> None:
    cli.main(["login", "--list", "--check"])
    out = capsys.readouterr().out
    assert unidentifiable.attempts == 0  # the lockout counter of such a box stays where it was
    assert "stored-but-failing" not in out
    assert "could not identify the box" in out and "no login was sent" in out


def test_a_single_login_check_sends_no_login_either(unidentifiable: Silent) -> None:
    code = cli.main(["login", "--check", "--driver", "openwrt", "--host", HOST])
    assert code != 0 and unidentifiable.attempts == 0


# ── P3: refusals name a stale entry; vendor names are not doubled ────────────
def test_the_refusal_names_the_stale_entry_for_this_address(
    huawei: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.empty()
    data["stale"][HOST] = {
        "driver": "ubee_evw32c",
        "username": "admin",
        "password": "old-ubee-pw",
        "reason": "now a Huawei",
    }
    credentials.save_file(data)
    assert cli.main(["status"]) == 8
    err = capsys.readouterr().err
    assert "a stored ubee_evw32c login for this address is stale" in err
    assert "huawei_hg8xxx" in err and "router login" in err
    assert "old-ubee-pw" not in err and huawei.logins == 0


def test_a_stale_refusal_does_not_claim_a_detection_that_never_ran(
    huawei: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.empty()
    data["stale"][HOST] = {"driver": "ubee_evw32c", "username": "admin", "password": "old"}
    credentials.save_file(data)
    monkeypatch.setenv("ROUTER_CLI_DRIVER", "huawei_hg8xxx")
    assert cli.main(["status"]) == 8
    err = capsys.readouterr().err
    assert "the driver in use is huawei_hg8xxx" in err and "now answers" not in err


def test_a_stale_entry_saved_with_a_port_is_named_too(
    huawei: HuaweiFake, capsys: pytest.CaptureFixture[str]
) -> None:
    data = credentials.empty()
    data["stale"][f"{HOST}:8080"] = {"driver": "ubee_evw32c", "username": "admin", "password": "x"}
    credentials.save_file(data)
    assert cli.main(["status"]) == 8
    err = capsys.readouterr().err
    assert "a stored ubee_evw32c login for this address is stale" in err
    assert f"`router forget {HOST}:8080`" in err  # the key it is stored under


def test_the_stale_entry_is_named_by_the_failure_not_raised_from_the_credentials_callback(
    huawei: HuaweiFake,
) -> None:
    """A driver that treats "no login" as an answer (FRITZ!Box's ``info()``) must still get
    None from its credentials callback."""
    import argparse

    from router_cli.commands import _common as C

    data = credentials.empty()
    data["stale"][HOST] = {"driver": "ubee_evw32c", "username": "admin", "password": "x"}
    credentials.save_file(data)
    args = argparse.Namespace(
        host=None, router=None, selector=None, driver=None, user=None, timeout=8.0,
        keep_session=False, allow_downgrade=False,
    )  # fmt: skip
    try:
        driver = C.open_driver(args)
        assert driver.credentials is not None and driver.credentials() is None
    finally:
        C.end_sessions()


def test_a_vendor_is_not_named_twice() -> None:
    from router_cli import drivers

    assert drivers.describe("miwifi", "Xiaomi Mesh System AX3000") == "Xiaomi Mesh System AX3000"
    assert drivers.describe("miwifi", "RD28") == "Xiaomi RD28"
    assert drivers.describe("miwifi", "") == "Xiaomi"


# ── P3: a changed password also replaces the keyring's ───────────────────────
class MemoryKeyring:
    name = "memory"

    def __init__(self) -> None:
        self.items: dict[str, str] = {}

    def available(self) -> bool:
        return True

    def get(self, key: str) -> str | None:
        return self.items.get(key)

    def set(self, key: str, secret: str) -> None:
        self.items[key] = secret

    def delete(self, key: str) -> bool:
        return self.items.pop(key, None) is not None


def test_a_password_change_updates_the_keyring_item_too(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = UbusFake({("luci", "setPassword"): lambda args: {}, ("system", "board"): lambda a: {}})
    fake.base_url = f"http://{HOST}"
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    keyring = MemoryKeyring()
    monkeypatch.setattr(credentials, "keyring_stores", lambda: [keyring])
    credentials.store(MAC, "openwrt", "root", "secret", prefer="keyring")
    saved = credentials.entry(MAC)
    assert saved is not None and not saved.password  # the password lives in the keyring only
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\nbrand-new\n"))
    assert cli.main(["password", "--password-stdin", "--yes", "--user", "root"]) == 0
    assert credentials.password_for(MAC, "openwrt", "root") == "brand-new"
    kept = credentials.entry(MAC)
    assert kept is not None and not kept.password  # still not in the file


# ── P3: the stores are flushed to disk around the atomic replace ─────────────
def test_the_credentials_file_is_fsynced_and_its_directory_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    synced = _record_fsyncs(monkeypatch)
    credentials.store(MAC, "huawei_hg8xxx", "root", "secret")
    assert stat.S_IFREG in synced and stat.S_IFDIR in synced


def test_the_address_cache_is_fsynced_and_created_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    synced = _record_fsyncs(monkeypatch)
    addresses.remember(MAC, HOST, "host")
    assert stat.S_IFREG in synced and stat.S_IFDIR in synced
    assert stat.S_IMODE(addresses.cache_path().parent.stat().st_mode) == 0o700


def _record_fsyncs(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The file types (regular file / directory) of every descriptor fsync'd, read at the call."""
    seen: list[int] = []
    real = os.fsync

    def fsync(fd: int) -> None:
        seen.append(stat.S_IFMT(os.fstat(fd).st_mode))
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    return seen


class RefusingKeyring(MemoryKeyring):
    def set(self, key: str, secret: str) -> None:
        raise OSError("the keyring is locked")


def test_a_keyring_that_refuses_the_new_password_is_reported_not_hidden(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = UbusFake({("luci", "setPassword"): lambda args: {}, ("system", "board"): lambda a: {}})
    fake.base_url = f"http://{HOST}"
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    keyring = MemoryKeyring()
    monkeypatch.setattr(credentials, "keyring_stores", lambda: [keyring])
    credentials.store(MAC, "openwrt", "root", "secret", prefer="keyring")
    monkeypatch.setattr(credentials, "keyring_stores", lambda: [RefusingKeyring()])
    monkeypatch.setattr(RefusingKeyring, "get", lambda self, key: keyring.items.get(key))
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\nbrand-new\n"))
    assert cli.main(["password", "--password-stdin", "--yes", "--user", "root"]) == 0
    err = capsys.readouterr().err
    assert "router's password changed" in err and "NOT updated" in err
    assert f"router login {MAC} --refresh" in err


def test_a_failed_save_leaves_no_temporary_copy_of_the_passwords(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing(handle: object) -> None:
        raise OSError("input/output error")

    monkeypatch.setattr(durable, "sync", failing)
    with pytest.raises(OSError, match="input/output error"):
        credentials.store(MAC, "huawei_hg8xxx", "root", "secret")
    assert list(credentials.path().parent.glob(".credentials-*")) == []


def test_the_neighbour_table_is_read_by_canonical_ipv6_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """link_local() writes ``fe80::0:ff:fe00:a0``; the kernel prints ``fe80::ff:fe00:a0``."""
    row = {"dst": "fe80::ff:fe00:a0", "lladdr": "02:00:00:00:00:A0", "state": ["REACHABLE"]}
    json_rows = json.dumps([row, {"dst": "fe80::1", "state": ["FAILED"]}])

    class Done:
        stdout = json_rows

    monkeypatch.setattr(sweep.shutil, "which", lambda name: "/sbin/ip")
    monkeypatch.setattr(sweep.subprocess, "run", lambda *a, **k: Done())
    assert World().link_local_mac("fe80::0:ff:fe00:a0%eth0") == "02:00:00:00:00:a0"
    assert World().link_local_mac("fe80::1%eth0") is None  # an entry that never resolved
    assert World().link_local_mac("fe80::0:ff:fe00:a0") is None  # no interface: ambiguous


def test_a_store_that_fails_after_the_change_is_reported_not_a_traceback(
    fakelan: FakeLan, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = UbusFake({("luci", "setPassword"): lambda args: {}, ("system", "board"): lambda a: {}})
    fake.base_url = f"http://{HOST}"
    fakelan.add(HOST, MAC, fake)
    fakelan.gateway_ip = HOST
    credentials.store(MAC, "openwrt", "root", "secret")

    def failing(handle: object) -> None:
        raise OSError("input/output error")

    monkeypatch.setattr(durable, "sync", failing)
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\nbrand-new\n"))
    assert cli.main(["password", "--password-stdin", "--yes", "--user", "root"]) == 0
    err = capsys.readouterr().err
    assert "NOT updated" in err and f"router login {MAC} --refresh" in err


def test_an_existing_cache_directory_keeps_its_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    shared = tmp_path / "shared-cache"
    shared.mkdir()
    shared.chmod(0o1777)
    monkeypatch.setenv("ROUTER_CLI_CACHE_DIR", str(shared))
    addresses.remember(MAC, HOST, "host")
    assert stat.S_IMODE(shared.stat().st_mode) == 0o1777  # a directory it did not create


# ── login --refresh over a typed http:// replaces the https pin, loudly ──────
def test_login_refresh_over_typed_http_says_it_replaces_the_pin(
    pinned: HuaweiFake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("secret\n"))
    code = cli.main(
        ["login", "--refresh", "--password-stdin", "--driver", "huawei_hg8xxx",
         "--host", f"http://{HOST}", "--user", "root"]
    )  # fmt: skip
    err = capsys.readouterr().err
    assert code == 0
    assert (
        f"pinned to https://{HOST}" in err and f"http://{HOST}" in err and "REPLACES the pin" in err
    )
    entry = credentials.entry(MAC)
    assert entry is not None and entry.scheme == "http"


def test_login_help_documents_that_refresh_replaces_the_pin(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        cli.main(["login", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "REPLACES an https pin" in out and "--allow-downgrade" in out
