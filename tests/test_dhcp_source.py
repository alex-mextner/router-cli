"""Synthetic source fixtures; no router, DNS or SSH access during tests."""

from __future__ import annotations

import json
import os
import shlex
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from router_cli import cli, device_selector
from router_cli import dhcp_source as D
from router_cli._errors import MissingTargetError, NetworkError, RouterError, UsageError
from router_cli.dhcp_cache import DhcpCache
from router_cli.inventory import Inventory, Sighting
from router_cli.models import Device, Reservation, RouterInfo

MAC = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"
THIRD = "02:00:00:00:00:03"
AT = "2026-01-01T00:00:00+00:00"
NOW = int(datetime.fromisoformat(AT).timestamp())
INFO = RouterInfo(driver="openwrt", host="192.0.2.1", model="test gateway")


def lease(mac: str = MAC, ip: str = "192.0.2.48", name: str = "test-pi", expiry: int = 0) -> str:
    return f"{expiry} {mac} {ip} {name} *\n"


def test_expiry_infinite_and_reservation_are_not_presence() -> None:
    parsed = D.parse(
        lease(expiry=NOW + 1) + lease(OTHER, "192.0.2.49", "*", NOW),
        f"dhcp-host={MAC},192.0.2.48 # saved reservation (no hostname)\n"
        f"dhcp-host={THIRD},192.0.2.50,spare,infinite\n",
    )
    rows = {r.mac: r for r in parsed.leases(NOW)}
    assert rows[MAC].kind == "reservation" and rows[MAC].active
    assert rows[MAC].hostname == "test-pi" and rows[MAC].expires is not None
    assert not rows[OTHER].active and rows[OTHER].hostname is None
    assert not rows[THIRD].active and rows[THIRD].kind == "reservation"
    forever = D.parse(lease(), "").leases(253402300000)[0]
    assert forever.active and forever.expires is None


def test_supported_single_mac_and_unsupported_forms_are_explicit() -> None:
    parsed = D.parse(
        "",
        "\n".join(
            [
                f"dhcp-host={MAC},set:known,192.0.2.48,test-pi,1h",
                f"dhcp-host={MAC},{OTHER},192.0.2.54,shared",
                f"dhcp-host={THIRD},set:tag-only",
                f"dhcp-host=tag:conditional,{THIRD},192.0.2.49",
                "dhcp-host=id:client,192.0.2.51",
                "dhcp-host=02:00:00:*,192.0.2.52",
                "dhcp-host=spare,[2001:db8::1]",
                "conf-dir=/etc/dnsmasq.d",
                "dhcp-hostsfile=/etc/dnsmasq.hosts",
                f"dhcp-host={THIRD},192.0.2.55,ignore",
            ]
        ),
    )
    assert {r.mac for r in parsed.records} == {MAC}
    assert len(parsed.warnings) == 7
    assert all(r.kind == "reservation" for r in parsed.records)


@pytest.mark.parametrize(
    "text",
    [
        "incomplete",
        lease(expiry=-1),
        lease(expiry=253402300800),
        lease(name="bad/name"),
        lease(ip="999.0.0.1"),
        lease() + lease(name="different"),
    ],
)
def test_malformed_lease_is_not_a_successful_empty_snapshot(text: str) -> None:
    with pytest.raises(RouterError):
        D.parse(text, "")


@pytest.fixture
def inv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Inventory:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    inventory = Inventory(tmp_path / "inventory.sqlite3")
    inventory._local = []
    yield inventory
    inventory.close()


def test_overlay_preserves_router_alias_presence_and_json_contract(inv: Inventory) -> None:
    inv.record_poll(
        INFO, [Device(MAC, "192.0.2.40", "old-name")], [Reservation(OTHER, "192.0.2.90")], at=AT
    )
    inv.record_discovery([Sighting(MAC, "192.0.2.40")], at=AT)
    inv.set_alias(MAC, name="My Pi")
    before = inv.devices(group=False)[0]
    timestamps = (before["first_seen"], before["last_seen"])
    raw_before = [dict(r) for r in inv.db.execute("SELECT * FROM devices")]
    meta_before = [tuple(r) for r in inv.db.execute("SELECT * FROM meta")]
    cache = DhcpCache(inv.db)
    cache.replace("lab", D.parse(lease(), f"dhcp-host={MAC},192.0.2.48"), AT)
    rows = {d["mac"]: d for d in inv.devices(group=False)}
    result = rows[MAC]
    assert result["online"] and result["ip"] == "192.0.2.40"
    assert result["hostname"] == "My Pi" and "test-pi" in result["names"]
    assert result["reserved_ip"] == "192.0.2.48"
    assert rows[OTHER]["reserved_ip"] == "192.0.2.90"
    assert (result["first_seen"], result["last_seen"]) == timestamps
    assert set(result) == set(before)
    assert inv.router() == {"driver": INFO.driver, "host": INFO.host, "model": INFO.model}
    assert [dict(r) for r in inv.db.execute("SELECT * FROM devices")] == raw_before
    assert [tuple(r) for r in inv.db.execute("SELECT * FROM meta")] == meta_before
    assert device_selector.resolve_mac("test-p", inv) == MAC
    assert device_selector.resolve_target("My Pi", inv) == ("192.0.2.40", MAC)


def test_source_only_device_no_observation_and_expiry_withdraws_it(inv: Inventory) -> None:
    cache = DhcpCache(inv.db)
    cache.replace("lab", D.parse(lease(expiry=NOW + 5), ""), AT)
    rows = inv.devices(now=datetime.fromtimestamp(NOW, UTC))
    assert len(rows) == 1
    assert rows[0]["online"] is False
    assert rows[0]["first_seen"] is None and rows[0]["last_seen"] is None
    assert rows[0]["ip_history"] == []
    assert inv.devices(now=datetime.fromtimestamp(NOW + 5, UTC)) == []
    assert inv.db.execute("SELECT COUNT(*) FROM presence").fetchone()[0] == 0
    assert inv.poll_count() == 0


def test_refresh_remove_and_failure_do_not_erase_other_owners(inv: Inventory) -> None:
    cache = DhcpCache(inv.db)
    inv.set_alias(MAC, name="Manual name")
    inv.record_poll(INFO, [], [Reservation(OTHER, "192.0.2.90")], at=AT)
    snapshot = D.parse(lease(), f"dhcp-host={MAC},192.0.2.48")
    cache.replace("one", snapshot, AT)
    cache.replace("two", snapshot, AT)
    cache.failed("one", "unreachable", "2026-01-01T00:01:00+00:00")
    assert cache.status("one")["stale"]
    assert cache.status("one")["refreshed_at"] == AT
    assert device_selector.resolve_target("test-pi", inv) == ("192.0.2.48", MAC)
    cache.replace("one", D.parse("", ""), "2026-01-01T00:02:00+00:00")
    assert device_selector.resolve_mac("test-pi", inv) == MAC  # source two still owns it
    cache.remove("two")
    with pytest.raises(MissingTargetError):
        device_selector.resolve_mac("test-pi", inv)
    rows = {d["mac"]: d for d in inv.devices(group=False)}
    assert rows[MAC]["hostname"] == "Manual name"
    assert rows[MAC]["reserved_ip"] is None and rows[MAC]["ip"] is None
    assert rows[OTHER]["reserved_ip"] == "192.0.2.90"


def test_conflicting_sources_do_not_guess_address(inv: Inventory) -> None:
    cache = DhcpCache(inv.db)
    cache.replace("one", D.parse(lease(), ""), AT)
    cache.replace("two", D.parse(lease(ip="192.0.2.49"), ""), AT)
    assert inv.ip_for_mac(MAC) is None
    assert cache.conflicts() == [{"mac": MAC, "ips": ["192.0.2.48", "192.0.2.49"]}]
    cache.replace("two", D.parse(lease(OTHER), ""), AT)
    with pytest.raises(UsageError, match="multiple devices"):
        inv.mac_for_ip("192.0.2.48")
    assert device_selector.resolve_target("192.0.2.48", inv) == ("192.0.2.48", None)
    with pytest.raises(UsageError, match="multiple devices"):
        device_selector.resolve_mac("192.0.2.48", inv)


def test_source_ssh_is_literal_and_trust_is_required() -> None:
    path = "/var/lib/dhcp/a ' quote; touch should-not-run"
    source = D.Source("lab", path, "/etc/dnsmasq.conf", "operator@dhcp-box")
    command = D.ssh_command(source)
    assert "BatchMode=yes" in command and "StrictHostKeyChecking=yes" in command
    assert "ForwardAgent=no" in command and "PermitLocalCommand=no" in command
    assert command[-2] == source.ssh
    remote = shlex.split(command[-1])
    assert remote[:2] == ["python3", "-c"]
    assert remote[2] == D._REMOTE_READER
    assert json.loads(remote[3]) == [path, "/etc/dnsmasq.conf"]
    with pytest.raises(UsageError):
        D.Source("lab", "/tmp/leases", ssh="-oProxyCommand=bad").validate()
    with pytest.raises(UsageError):
        D.Source("lab", "/tmp/leases\nother").validate()


def test_local_reads_are_bounded_regular_files(tmp_path: Path) -> None:
    leases = tmp_path / "leases"
    leases.write_text(lease())
    parsed = D.read_source(D.Source("lab", str(leases)))
    assert parsed.records[0].mac == MAC and parsed.warnings
    with pytest.raises(RouterError):
        D.read_source(D.Source("lab", str(tmp_path)))
    leases.write_bytes(b"x" * (D.MAX_FILE_BYTES + 1))
    with pytest.raises(RouterError):
        D.read_source(D.Source("lab", str(leases)))
    if hasattr(os, "mkfifo"):
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        with pytest.raises(RouterError):
            D.read_source(D.Source("lab", str(pipe)))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SSH pipe reader")
def test_ssh_output_and_time_limits_reap_child(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(D, "MAX_OUTPUT_BYTES", 32)
    with pytest.raises(RouterError, match="exceeds"):
        D._run_ssh([sys.executable, "-c", "import sys; sys.stderr.write('x'*1000)"])
    monkeypatch.setattr(D, "READ_TIMEOUT", 0.1)
    with pytest.raises(NetworkError, match="timed out"):
        D._run_ssh([sys.executable, "-c", "import time; time.sleep(30)"])


def test_cli_private_config_refresh_failure_remove(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inventory.sqlite3"))
    leases = tmp_path / "leases"
    leases.write_text(lease())
    assert cli.main(["dhcp-source", "add", "lab", "--lease-file", str(leases)]) == 0
    assert (tmp_path / "cfg/dhcp-sources.json").stat().st_mode & 0o077 == 0
    assert cli.main(["dhcp-source", "refresh", "lab", "--json"]) == 0
    with Inventory() as inventory:
        assert device_selector.resolve_target("test-pi", inventory) == ("192.0.2.48", MAC)
        assert inventory.router()["host"] is None
    capsys.readouterr()
    leases.write_text("truncated")
    assert cli.main(["dhcp-source", "refresh", "lab", "--json"]) == 10
    result = json.loads(capsys.readouterr().out)
    assert result["sources"][0]["stale"]
    assert result["sources"][0]["refreshed_at"]
    assert cli.main(["dhcp-source", "leases", "lab", "--cached", "--match", "test-pi"]) == 0
    assert cli.main(["dhcp-source", "remove", "lab"]) == 0
    with Inventory() as inventory:
        with pytest.raises(MissingTargetError):
            device_selector.resolve_mac("test-pi", inventory)
        assert inventory.devices() == []


def test_config_rejects_insecure_permissions_and_unknown_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path))
    path = tmp_path / "dhcp-sources.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "sources": {
                    "lab": {"lease_file": "/var/lib/dnsmasq.leases", "command": "do-anything"},
                },
            }
        )
    )
    path.chmod(0o600)
    with pytest.raises(UsageError):
        D.load_sources()
    path.write_text('{"version":1,"sources":{}}')
    path.chmod(0o644)
    if sys.platform != "win32":
        with pytest.raises(UsageError, match="not private"):
            D.load_sources()


def test_dhcp_ownership_replaces_offline_history_consistently(inv: Inventory) -> None:
    inv.record_poll(INFO, [Device(MAC, "192.0.2.48", "old-client")], None, at=AT)
    inv.record_poll(INFO, [], None, at="2026-01-01T00:01:00+00:00")
    cache = DhcpCache(inv.db)
    cache.replace("lab", D.parse(lease(OTHER, name="new-client"), ""), AT)
    assert inv.mac_for_ip("192.0.2.48") == OTHER
    assert inv.ip_to_mac()["192.0.2.48"] == OTHER
    assert inv.ip_for_mac(MAC) is None
    assert device_selector.resolve_target("new-client", inv) == ("192.0.2.48", OTHER)
    with pytest.raises(MissingTargetError):
        device_selector.resolve_target("old-client", inv)
    rows = {r["mac"]: r for r in inv.devices(group=False)}
    assert rows[MAC]["ip"] is None
    assert rows[MAC]["ip_history"][0]["ip"] == "192.0.2.48"
    # A later real observation owns the address, above a cached DHCP claim.
    inv.record_discovery([Sighting(MAC, "192.0.2.48")], at="2026-01-01T00:02:00+00:00")
    assert inv.mac_for_ip("192.0.2.48") == MAC
    assert inv.ip_to_mac()["192.0.2.48"] == MAC
    assert inv.ip_for_mac(OTHER) is None


def test_legacy_offline_lookup_still_uses_most_recent_observation(inv: Inventory) -> None:
    inv.record_poll(INFO, [Device(MAC, "192.0.2.48")], None, at=AT)
    inv.record_poll(INFO, [Device(OTHER, "192.0.2.48")], None, at="2026-01-01T00:01:00+00:00")
    inv.record_poll(INFO, [], None, at="2026-01-01T00:02:00+00:00")
    assert inv.mac_for_ip("192.0.2.48") == OTHER
    assert inv.ip_to_mac()["192.0.2.48"] == OTHER


def test_non_ethernet_entries_are_explicitly_omitted() -> None:
    parsed = D.parse(
        lease() + "0 06-02:00:00:00:00:02 192.0.2.49 other *\n" + "0 01- 192.0.2.50 unnamed *\n",
        "",
    )
    assert [r.mac for r in parsed.records] == [MAC]
    assert len(parsed.warnings) == 2
    assert all("non-Ethernet" in warning for warning in parsed.warnings)


def test_mac_like_hostnames_and_comment_only_include_are_not_misinterpreted() -> None:
    parsed = D.parse(
        "",
        f"dhcp-host={MAC},192.0.2.48,aabbccddeeff\n"
        "dhcp-host=aabbccddeeff,192.0.2.49\n"
        "read-ethers   # use the system hosts file\n",
    )
    assert parsed.records == [D.Record(MAC, "192.0.2.48", "aabbccddeeff", "reservation")]
    assert len(parsed.warnings) == 2
    assert any("read-ethers" in warning for warning in parsed.warnings)


def test_shared_reservation_does_not_invent_an_active_interface(inv: Inventory) -> None:
    parsed = D.parse("", f"dhcp-host={MAC},{OTHER},192.0.2.48,shared")
    assert parsed.records == []
    assert parsed.warnings == ["config line 1: shared multi-MAC reservation omitted"]
    cache = DhcpCache(inv.db)
    cache.replace("lab", parsed, AT)
    assert inv.devices() == []
    assert cache.conflicts() == []
    # The actual lease identifies the current interface without guessing a group.
    cache.replace(
        "lab", D.parse(lease(name="shared"), f"dhcp-host={MAC},{OTHER},192.0.2.48,shared"), AT
    )
    assert device_selector.resolve_target("shared", inv) == ("192.0.2.48", MAC)
    assert cache.conflicts() == []


def test_reservation_pending_next_lease_is_not_an_address_conflict(inv: Inventory) -> None:
    cache = DhcpCache(inv.db)
    cache.replace("lab", D.parse(lease(), f"dhcp-host={MAC},192.0.2.49"), AT)
    assert cache.conflicts() == []
    assert inv.ip_for_mac(MAC) == "192.0.2.48"
    rows = inv.devices(group=False)
    assert rows[0]["reserved_ip"] == "192.0.2.49"


def test_selector_order_retains_online_then_newest_then_mac(inv: Inventory) -> None:
    inv.record_poll(INFO, [Device(MAC, "192.0.2.48", "old")], None, at=AT)
    inv.record_poll(
        INFO, [Device(OTHER, "192.0.2.49", "new")], None, at="2026-01-01T00:01:00+00:00"
    )
    inv.record_poll(INFO, [], None, at="2026-01-01T00:02:00+00:00")
    inv.set_alias(THIRD, name="never seen")
    assert [r["mac"] for r in inv.selector_rows()] == [OTHER, MAC, THIRD]
    inv.record_discovery([Sighting(MAC, "192.0.2.48")], at=AT)
    assert inv.selector_rows()[0]["mac"] == MAC


def test_read_only_commands_never_lock_or_reconcile_other_config_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inventory.sqlite3"))
    leases = tmp_path / "leases"
    leases.write_text(lease())
    assert cli.main(["dhcp-source", "add", "lab", "--lease-file", str(leases)]) == 0
    assert cli.main(["dhcp-source", "refresh", "lab"]) == 0

    def forbidden_lock() -> None:
        raise AssertionError("read-only verb acquired the writer lock")

    monkeypatch.setattr(D, "config_lock", forbidden_lock)
    assert cli.main(["dhcp-source", "list", "--json"]) == 0
    assert cli.main(["dhcp-source", "leases", "lab", "--cached", "--json"]) == 0
    assert cli.main(["dhcp-source", "leases", "lab", "--json"]) == 0
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "another-config"))
    assert cli.main(["dhcp-source", "list", "--json"]) == 0
    with Inventory() as inventory:
        assert DhcpCache(inventory.db).snapshot("lab").records


@pytest.mark.parametrize("readd", [False, True])
def test_refresh_does_not_resurrect_removed_or_identically_readded_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, readd: bool
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ROUTER_CLI_DB", str(tmp_path / "inventory.sqlite3"))
    leases = tmp_path / "leases"
    leases.write_text(lease())
    assert cli.main(["dhcp-source", "add", "lab", "--lease-file", str(leases)]) == 0
    original = D.load_sources()["lab"]

    def pending_read(source: D.Source) -> D.Snapshot:
        assert source == original
        # This also proves the refresh does not hold a lock during network I/O.
        assert cli.main(["dhcp-source", "remove", "lab"]) == 0
        if readd:
            assert cli.main(["dhcp-source", "add", "lab", "--lease-file", str(leases)]) == 0
            assert D.load_sources()["lab"].generation != original.generation
        return D.parse(lease(), "")

    monkeypatch.setattr(D, "read_source", pending_read)
    assert cli.main(["dhcp-source", "refresh", "lab"]) == 2
    with Inventory() as inventory:
        assert inventory.db.execute("SELECT COUNT(*) FROM dhcp_records").fetchone()[0] == 0


def test_source_filesystem_failures_are_actionable_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ROUTER_CLI_CONFIG_DIR", str(tmp_path))

    def cannot_create(*args: object, **kwargs: object) -> None:
        raise PermissionError("synthetic permission failure")

    with monkeypatch.context() as patch:
        patch.setattr(D.os, "open", cannot_create)
        with pytest.raises(UsageError, match="cannot open DHCP source lock"), D.config_lock():
            pass
    with monkeypatch.context() as patch:
        patch.setattr(D.tempfile, "mkstemp", cannot_create)
        with pytest.raises(UsageError, match="cannot save DHCP source configuration"):
            D.save_sources({})
