"""credentials_legacy — the one-time move of an IP-keyed ``credentials.json`` (version 1) to
the MAC-keyed version 2, and the retry of what could not move yet.

Version 1 keyed a login by ADDRESS: ``{"routers": {"192.168.0.1": {"driver": "ubee_evw32c",
"username": "admin", "password": "..."}}, "default": "192.168.0.1"}``. An address is not a
router: the Ubee that was at ``192.168.0.1`` may be a Huawei gateway today and its password
must not be tried on it (a few bad logins lock some gateways out). So every entry is looked
at once, with packets that change nothing (ARP / ICMP, then the GET-only driver probes):

    the host answers, and the driver saved for it recognises it    -> bound to its MAC
    the host answers, and ANOTHER driver recognises it              -> ``stale``: kept, never
                                                                       used, reported once
    the host does not answer (or cannot be verified)                -> ``pending`` under the
                                                                       old address, retried at
                                                                       the next use

Nothing is ever deleted and no password is lost: the old file is copied to
``credentials.json.v1.bak`` (0600) before the new one is written, a password that lives in an
OS keyring is copied to its MAC-keyed item before the entry is bound (and the entry stays
``pending`` if that fails), and a pending entry waits as long as it takes. Passwords are never
printed.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime
from typing import Any

from . import credentials, drivers
from ._errors import NetworkError, RouterCliError
from .lan import world as _world
from .models import is_ipv4

PROBE_TIMEOUT_S = 4.0
RETRY_AFTER_S = 300  # a pending address that answered but could not be verified waits this long
SECRET_KEYS = ("driver", "username", "password")
_UNSAVED: dict[str, dict[str, Any]] = {}  # migrations that could not be written, per file


def _say(message: str) -> None:
    print(f"router: {message}", file=sys.stderr)


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _canonical(name: str) -> str:
    return drivers.ALIASES.get(name.lower(), name.lower())


def _inspect(host: str, saved_driver: str) -> tuple[str, str, tuple[str, str] | None, str]:
    """(verdict, mac, what the GET-only probes found, why) for an address: verdict is
    ``bound`` / ``stale`` / ``pending``."""
    world = _world.WORLD
    if not is_ipv4(host):
        return "pending", "", None, f"{host} is not an IPv4 address, so it has no MAC to bind to"
    mac = world.mac_at(host)
    if mac is None:
        return "pending", "", None, f"{host} did not answer"
    try:
        found = drivers.detect(world.transport(f"http://{host}", PROBE_TIMEOUT_S))
    except NetworkError as exc:
        return "pending", mac, None, f"{host} answers ARP but not HTTP ({exc.why or exc.what})"
    except RouterCliError as exc:
        return "pending", mac, None, exc.what
    if found is None:
        return (
            "pending",
            mac,
            None,
            f"{host} answers, but no driver recognises it, so {saved_driver or 'the entry'} "
            "cannot be verified",
        )
    if not saved_driver or _canonical(saved_driver) == found[0]:
        kind, other = _history_of(host, mac)
        if kind == "other":
            return (
                "stale",
                mac,
                found,
                f"the inventory last saw another device at {host} ({other}), so the login saved "
                "for it may belong to that one: it is not bound to the box answering now",
            )
        if kind == "unclear":
            return (
                "unclear",
                mac,
                found,
                f"another device ({other}) held {host} before this one, so it is not clear whose "
                f"login was saved for it; kept, not used (`router login {host}` stores one for "
                "the box that answers)",
            )
        return "bound", mac, found, ""
    label = f"{drivers.get(found[0]).vendor} {found[1]}".strip()
    return (
        "stale",
        mac,
        found,
        f"{host} answers as a {label} (driver {found[0]}), not {saved_driver}",
    )


def _sightings(host: str) -> list[tuple[str, str]]:
    """(mac, last_seen) of every device the inventory ever saw at ``host`` (none when there is
    no inventory)."""
    from .config import db_path
    from .inventory import Inventory

    path = db_path()
    if not path.exists():
        return []
    try:
        with Inventory(path) as inv:
            rows = inv.db.execute(
                "SELECT mac, last_seen FROM ip_history WHERE ip = ? "
                "UNION SELECT mac, last_seen FROM devices WHERE ip = ? AND last_seen IS NOT NULL",
                (host, host),
            ).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [(str(r["mac"]), str(r["last_seen"] or "")) for r in rows]


def _history_of(host: str, mac: str) -> tuple[str, str]:
    """What the inventory says about who held ``host``, judged by the MOST RECENT sighting only:
    ("other", mac) the latest holder was another box (a replacement: the saved login is its
    predecessor's), ("unclear", mac) another box held it earlier or at the same moment, so
    nobody can say whose login this is, ("", "") nothing against the box answering now.
    An inventory that is missing or never saw the address proves nothing."""
    from .inventory import _same_box

    seen = _sightings(host)
    if not seen:
        return "", ""
    newest = max(at for _m, at in seen)
    latest = [m for m, at in seen if at == newest]
    strangers = [m for m, _at in seen if not _same_box(m, mac)]
    now = [m for m in latest if m in strangers]
    if now and len(now) == len(latest):
        return "other", now[0]
    return ("unclear", strangers[0]) if strangers else ("", "")


def _unique_name(base: str, mac: str, taken: set[str]) -> str:
    name = base or "router"
    if name.casefold() in taken:
        name = f"{name}-{mac[-5:].replace(':', '')}"
    return name


def _carry_password(
    raw: dict[str, Any], host: str, mac: str, found: tuple[str, str] | None, cleanup: list[str]
) -> bool:
    """Make the login's password available under the MAC: it is in the file, or it is copied
    to the keyring item the committed record will use (its canonical driver, the MAC). False
    when it could not be (the entry must not move). The address-keyed item is only queued in
    ``cleanup``: it is deleted after the new file is written, never before."""
    if raw.get("password"):
        return True
    driver, user = str(raw.get("driver") or ""), str(raw.get("username") or "")
    old_key = credentials.key_for(driver, host, user)
    secret = credentials.keyring_get(old_key)
    keyring = credentials.available_keyring()
    if not secret or keyring is None:
        return False
    new_key = credentials.key_for(found[0] if found else driver, mac, user)
    try:
        keyring.set(new_key, secret)
    except (OSError, subprocess.SubprocessError):
        return False  # a keyring that refuses leaves the entry pending
    if credentials.keyring_get(new_key) != secret:
        return False
    cleanup.append(old_key)
    return True


def _drop_keys(keys: list[str]) -> None:
    """Delete the address-keyed keyring items whose passwords now live under a MAC."""
    for store in credentials.keyring_stores():
        if store.available():
            for key in keys:
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    store.delete(key)


def _bind(
    data: dict[str, Any],
    host: str,
    raw: dict[str, Any],
    mac: str,
    found: tuple[str, str] | None,
    cleanup: list[str],
) -> str | None:
    """Move one entry into ``routers`` under ``mac``. Returns why it could not, else None."""
    if any(
        mac == key or mac in (r.get("macs") or [])
        for key, r in data["routers"].items()
        if isinstance(r, dict)
    ):
        return f"{host} is the same router as an entry already stored"
    if not _carry_password(raw, host, mac, found, cleanup):
        return "its password is in the OS keyring and could not be copied under the MAC"
    taken = {str(r.get("name") or "").casefold() for r in data["routers"].values()}
    record: dict[str, Any] = {
        "name": _unique_name(found[1] if found else "", mac, taken),
        "macs": [mac],
        "driver": found[0] if found else str(raw.get("driver") or ""),
        "username": str(raw.get("username") or ""),
    }
    if raw.get("password"):
        record["password"] = str(raw["password"])
    data["routers"][mac] = record
    return None


def _pending(raw: dict[str, Any], reason: str, was_default: bool) -> dict[str, Any]:
    row: dict[str, Any] = {k: raw[k] for k in SECRET_KEYS if raw.get(k)}
    row.update(since=_now(), reason=reason)
    if was_default:
        row["was_default"] = True
    return row


def _stale(
    raw: dict[str, Any], why: str, found: tuple[str, str] | None, mac: str
) -> dict[str, Any]:
    return {
        **{k: raw[k] for k in SECRET_KEYS if raw.get(k)},
        "reason": why,
        "found_driver": found[0] if found else "",
        "found_mac": mac,
        "since": _now(),
        "reported": True,
    }


def _backup() -> str:
    """Copy the old file next to it, created 0600 BEFORE a byte is written (the copy holds
    every password in clear)."""
    source = credentials.path()
    target = source.with_name(source.name + ".v1.bak")
    n = 1
    while True:
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
            break
        except FileExistsError:
            n += 1
            target = source.with_name(f"{source.name}.v1.bak.{n}")
    with os.fdopen(fd, "wb") as handle:
        handle.write(source.read_bytes())
    return target.name


def unmigrated(raw: dict[str, Any]) -> dict[str, Any]:
    """The version-2 view of a version-1 file when migrating is not allowed (no packet may
    be sent): every entry is ``pending`` under its address. Nothing is written."""
    rows = raw.get("routers")
    v1: dict[str, Any] = rows if isinstance(rows, dict) else {}
    default = credentials.host_key(str(raw.get("default") or ""))
    data = credentials.empty()
    for key, rec in v1.items():
        if isinstance(rec, dict):
            host = credentials.host_key(str(key))
            data["pending"][host] = _pending(rec, "not migrated yet", host == default)
    return data


def migrate(raw: dict[str, Any]) -> dict[str, Any]:
    """The version-2 document for a version-1 ``raw`` (written to disk, the old file kept).
    Done once: under the file lock, a second process that finds it migrated just reads it."""
    key = str(credentials.path())
    if key in _UNSAVED:  # a migration that could not be written is not redone on every read
        return _UNSAVED[key]
    with credentials.locked():
        fresh = credentials.read_raw()
        if fresh is not None and credentials.is_version_2(fresh):
            return credentials.load_file()
        data, written = _migrate(fresh if fresh is not None else raw)
        if not written:
            _UNSAVED[key] = data
        return data


Inspected = tuple[str, str, "tuple[str, str] | None", str]  # (verdict, mac, found, why)


def _place(
    data: dict[str, Any],
    host: str,
    rec: dict[str, Any],
    inspected: Inspected,
    was_default: bool,
    cleanup: list[str],
) -> tuple[str, str, str]:
    """Put one inspected entry where its verdict says; return (outcome, the line to report,
    why it is not bound)."""
    verdict, mac, found, why = inspected
    if verdict == "bound":
        why = _bind(data, host, rec, mac, found, cleanup) or ""
        if not why:
            if was_default:
                data["default"] = mac
            bound = data["routers"][mac]
            return "bound", f"{host} -> {bound['name']} ({bound['driver']}): bound to its MAC", ""
        verdict = "pending"
    if verdict == "stale":
        data["stale"][host] = _stale(rec, why, found, mac)
        return (
            "stale",
            f"{host}: {why}. The saved password is NOT used for it; kept as stale "
            f"(`router forget {host}` removes it)",
            why,
        )
    row = data["pending"][host] = _pending(rec, why, was_default)
    if verdict == "unclear":
        # ambiguity is facts about the past, not a state that heals: never retried (a lost or
        # rebuilt inventory must not be able to bind this password to whoever answers now)
        row["ambiguous"] = True
        return "pending", f"{host}: {why}; kept, never retried", why
    return "pending", f"{host}: {why}; kept as pending, retried at the next use", why


def _migrate(raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    rows = raw.get("routers")
    v1: dict[str, Any] = rows if isinstance(rows, dict) else {}
    default = credentials.host_key(str(raw.get("default") or ""))
    data = credentials.empty()
    lines: list[str] = []
    cleanup: list[str] = []
    for key, rec in v1.items():
        if isinstance(rec, dict):
            host = credentials.host_key(str(key))
            inspected = _inspect(host, str(rec.get("driver") or ""))
            lines.append(_place(data, host, rec, inspected, host == default, cleanup)[1])
    try:
        backup = _backup()
        credentials.save_file(data)
    except OSError as exc:
        _say(f"could not rewrite {credentials.path()} as version 2 ({exc}); using it unchanged")
        return data, False
    _drop_keys(cleanup)
    _say(
        f"{credentials.path().name} is now keyed by router MAC (version 2); the old file is "
        f"kept as {backup}"
    )
    for line in lines:
        _say(f"  {line}")
    return data, True


def _due(rec: dict[str, Any]) -> bool:
    """Whether a pending entry is retried now. An address that did not answer is cheap to
    ask again (one ARP probe); one that answered but could not be verified (no web server, no
    driver recognises it) is asked again every few minutes, not by every command."""
    if rec.get("ambiguous"):
        return False
    if str(rec.get("reason") or "").endswith("did not answer"):
        return True
    try:
        return time.time() - datetime.fromisoformat(str(rec.get("tried_at"))).timestamp() >= (
            RETRY_AFTER_S
        )
    except ValueError:
        return True


def heal() -> bool:
    """Retry the pending entries once; True when the file changed (and was saved).

    The probes run WITHOUT the file lock (they take seconds); the result is applied to a
    fresh read under it, to the entries that are still pending, so a ``forget`` or a login
    that happened meanwhile is never undone, and an entry another process ruled ambiguous while
    these probes ran is not bound by their (older) verdict."""
    pending = credentials.load_file().get("pending") or {}
    verdicts = {
        host: _inspect(host, str(rec.get("driver") or ""))
        for host, rec in pending.items()
        if isinstance(rec, dict) and _due(rec)
    }
    if not verdicts:
        return False
    changed = False
    cleanup: list[str] = []
    with credentials.locked():
        data = credentials.load_file()
        for host, inspected in verdicts.items():
            rec = data["pending"].get(host)
            # not forgotten, and not ruled ambiguous, meanwhile: the probe ran before that
            if isinstance(rec, dict) and not rec.get("ambiguous"):
                changed |= _retry(data, host, rec, inspected, cleanup)
        if changed:
            credentials.save_file(data)
            _drop_keys(cleanup)
    return changed


def _retry(
    data: dict[str, Any],
    host: str,
    rec: dict[str, Any],
    inspected: Inspected,
    cleanup: list[str],
) -> bool:
    """Apply one retry to the fresh document; True when something about the entry changed."""
    outcome, line, why = _place(data, host, rec, inspected, bool(rec.get("was_default")), cleanup)
    if outcome != "pending":
        del data["pending"][host]
        _say(line.replace("; kept as pending, retried at the next use", ""))
        return True
    row = data["pending"][host]
    row["since"] = rec.get("since", row["since"])
    if rec.get("reason") == why and why.endswith("did not answer"):
        return False
    row["tried_at"] = _now()
    return True
