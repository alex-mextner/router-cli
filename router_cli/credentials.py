"""credentials — which router, which driver, which user, and its password.

THE FILE (primary store)
    ``$XDG_CONFIG_HOME/router-cli/credentials.json`` (``~/.config/router-cli/``;
    ``ROUTER_CLI_CONFIG_DIR`` overrides the directory)::

        {
          "version": 2,
          "routers": {
            "02:00:00:00:00:01": {"name": "gateway", "macs": ["02:00:00:00:00:01"],
                                  "driver": "huawei_hg8xxx", "username": "root",
                                  "password": "..."}
          },
          "default": "02:00:00:00:00:01",
          "pending": {"192.168.0.30": {"driver": "miwifi", "username": "admin", ...}},
          "stale": {"192.168.0.1": {"driver": "ubee_evw32c", ..., "reason": "..."}}
        }

    A router is identified by its MAC (the LAN/bridge MAC, lowercase colon form: what ARP
    shows for its address), with every other MAC it reports in ``macs`` (radios, other
    interfaces); a login belongs to that identity, NOT to an address. The file holds no IP: where
    the router is now is found again by its MAC (``router_cli.addresses``). ``default`` is a
    MAC or a name; unset, it is the only stored router, else the gateway's.

    The directory is created 0700 and the file 0600, and router-cli REFUSES to read a file
    that is group- or world-readable rather than quietly using a password other users can
    read. It is written by ``router login`` (password from a getpass prompt) and may be
    written by hand.

    ``pending`` and ``stale`` hold what a version-1 file (keyed by IP) could not be bound to a
    MAC: an address that did not answer (retried at the next use) and an address whose device
    is no longer the one the entry was saved for. A stale password is never sent to anything
    (see :mod:`router_cli.credentials_legacy`).

THE OS KEYRING (optional)
    ``router login --store keyring`` puts the password in the Secret Service
    (``secret-tool``), the macOS keychain (``security``) or Windows Credential Manager, and
    writes the file entry WITHOUT a password. A password in the file always takes
    precedence; the keyring is only asked when the file has none. (A keyring that stays
    locked under autologin — common on headless boxes — is why the file is primary.)

WHAT NEVER HAPPENS
    The password never goes through argv (visible in ``ps``), an environment variable, a log
    line or dry-run output. ``secret-tool`` reads it from stdin, ``security -i`` reads its
    command from stdin, the Windows API takes a buffer.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from . import durable
from ._errors import RouterCliError, UsageError
from .config import config_dir
from .models import is_mac, normalize_mac

SERVICE = "router-cli"
FILENAME = "credentials.json"
VERSION = 2


def host_key(host: str) -> str:
    """'http://192.168.0.1/' -> '192.168.0.1'."""
    return host.strip().split("://", 1)[-1].rstrip("/")


def host_address(raw: str) -> str:
    """The address part of a host key, without scheme, path or port."""
    key = host_key(raw).split("/", 1)[0]
    if key.startswith("["):
        return key.split("]", 1)[0] + "]"
    if key.count(":") == 1:
        return key.rsplit(":", 1)[0]
    return key


def key_for(driver: str, ident: str, user: str) -> str:
    """The keyring item of a login: ``ident`` is the router's MAC (an old address for a
    pending / stale entry)."""
    return f"{driver}:{host_key(ident)}:{user}"


# ── the file ─────────────────────────────────────────────────────────────────
def path() -> Path:
    return config_dir() / FILENAME


@dataclass
class Entry:
    """One stored login. ``mac`` is the router's identity (empty for a pending entry);
    ``state`` is ``ok``, ``pending`` (not bound to a MAC yet) or ``stale`` (saved for a device
    that is not the one at that address any more: ``reason`` says what answers there)."""

    mac: str
    name: str = ""
    macs: tuple[str, ...] = ()
    driver: str = ""
    username: str = ""
    password: str = ""
    state: str = "ok"
    reason: str = ""
    host: str = ""  # the address a pending / stale entry was saved under
    reported: bool = False
    scheme: str = ""  # "http" / "https": what the login succeeded on ("" = never recorded: http)
    port: int = 0  # 0 = the scheme's default
    flow: str = ""  # the login flow it succeeded with ("" = never recorded or one flow)
    access_point: bool = False  # the device itself said it is no router (a repeater, a node)

    def base_for(self, ip: str) -> str:
        """The URL of this router at ``ip``: the scheme and port its login succeeded on. The
        address moves; the endpoint does not, and an https router is never asked over http."""
        port = f":{self.port}" if self.port else ""
        return f"{self.scheme or 'http'}://{ip}{port}"

    @property
    def pinned_https(self) -> bool:
        return self.scheme == "https"

    def has_mac(self, mac: str) -> bool:
        return mac.lower() in {self.mac, *self.macs}


def _check_permissions(p: Path) -> None:
    if sys.platform == "win32":
        return
    mode = p.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise UsageError(
            what=f"refusing to use {p}: it is readable by other users",
            why=f"its mode is {stat.filemode(mode)}; a stored password must be private",
            how=f"chmod 600 {p}",
        )


_lock_state = threading.local()
_migration_off = 0


@contextlib.contextmanager
def locked() -> Iterator[None]:
    """Serialise a read-modify-write of the file across processes (``flock`` on a sidecar
    file; re-entrant in a thread). Without it, two commands writing at once lose an update:
    a ``forget`` undone by a concurrent ``heal``, a ``login`` overwritten by another."""
    depth = getattr(_lock_state, "depth", 0)
    handle = None
    if depth == 0 and sys.platform != "win32":
        import fcntl

        p = path().with_name(FILENAME + ".lock")
        p.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(p.parent, stat.S_IRWXU)
        fd = os.open(p, os.O_RDWR | os.O_CREAT, stat.S_IRUSR | stat.S_IWUSR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        handle = fd
    _lock_state.depth = depth + 1
    try:
        yield
    finally:
        _lock_state.depth = depth
        if handle is not None:
            os.close(handle)  # closing the descriptor releases the lock


@contextlib.contextmanager
def no_migration() -> Iterator[None]:
    """Inside this block an old IP-keyed file is NOT migrated (no packet is sent, nothing is
    written): its entries read as ``pending``. For the background timer, which must not probe
    the gateway, and for checks that promise to stay local."""
    global _migration_off
    _migration_off += 1
    try:
        yield
    finally:
        _migration_off -= 1


def migration_off() -> bool:
    """Whether :func:`no_migration` is in force (nothing may be probed or rewritten)."""
    return bool(_migration_off)


def read_raw() -> dict[str, Any] | None:
    """The file as written (any version), or None when there is none."""
    p = path()
    if not p.exists():
        return None
    _check_permissions(p)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UsageError(
            what=f"could not read {p}",
            why=str(exc),
            how="fix the JSON (see `router login --help` for the format) or run `router login`",
        ) from exc
    if not isinstance(raw, dict):
        raise UsageError(what=f"{p} must hold a JSON object", why="", how="run `router login`")
    return raw


def empty() -> dict[str, Any]:
    return {"version": VERSION, "routers": {}, "default": "", "pending": {}, "stale": {}}


def is_version_2(raw: dict[str, Any]) -> bool:
    """A file that says ``"version": 2``, or a hand-written one keyed by MACs only."""
    if raw.get("version") == VERSION:
        return True
    rows = raw.get("routers")
    return (
        raw.get("version") is None
        and isinstance(rows, dict)
        and bool(rows)
        and all(is_mac(str(key)) for key in rows)
    )


def load_file() -> dict[str, Any]:
    """The credentials as a version-2 document. A version-1 file (keyed by IP) is migrated
    first, once (see :mod:`router_cli.credentials_legacy`)."""
    raw = read_raw()
    if raw is None:
        return empty()
    if not is_version_2(raw):
        from . import credentials_legacy  # lazy: it talks to the LAN

        if _migration_off:
            return credentials_legacy.unmigrated(raw)
        return credentials_legacy.migrate(raw)
    out = empty()
    for section in ("routers", "pending", "stale"):
        rows = raw.get(section)
        out[section] = rows if isinstance(rows, dict) else {}
    # a hand-written key in another spelling is the same router
    out["routers"] = {
        (normalize_mac(str(k)) if is_mac(str(k)) else str(k)): v for k, v in out["routers"].items()
    }
    default = raw.get("default")
    out["default"] = default if isinstance(default, str) else ""
    return out


def save_file(data: dict[str, Any]) -> Path:
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(p.parent, stat.S_IRWXU)
    fd, name = tempfile.mkstemp(prefix=".credentials-", suffix=".tmp", dir=p.parent)  # 0600
    tmp = Path(name)
    document = {**data, "version": VERSION}
    for section in ("pending", "stale"):
        if not document.get(section):
            document.pop(section, None)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # codeql[py/clear-text-storage-sensitive-data]
            # Justified: this file IS the documented credential store (the OS keyring is often
            # locked on headless machines). It is created 0600 inside a 0700 directory before
            # anything is written, and load_file() refuses to read it if that ever loosens.
            handle.write(json.dumps(document, indent=2) + "\n")
            durable.sync(handle)
        if sys.platform != "win32":
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        durable.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)  # a failed save must not leave every password in a temp file
        raise
    return p


_FLOW = re.compile(r"[a-z0-9_]{1,16}")


def _flow_of(raw: Any) -> str:
    """A stored login flow: a short lowercase word; anything else is ignored (an unknown or
    hand-edited value must not stop the file from loading or reach a driver)."""
    return raw if isinstance(raw, str) and _FLOW.fullmatch(raw) else ""


def _entry_of(mac: str, raw: Any, state: str = "ok", host: str = "") -> Entry | None:
    if not isinstance(raw, dict):
        return None
    macs = tuple(
        dict.fromkeys(
            normalize_mac(str(m)) for m in [mac, *(raw.get("macs") or [])] if m and is_mac(str(m))
        )
    )
    return Entry(
        mac=macs[0] if macs else "",
        name=str(raw.get("name") or ""),
        macs=macs,
        driver=str(raw.get("driver") or ""),
        username=str(raw.get("username") or ""),
        password=str(raw.get("password") or ""),
        state=state,
        reason=str(raw.get("reason") or ""),
        host=host,
        reported=bool(raw.get("reported")),
        scheme=str(raw.get("scheme") or "") if raw.get("scheme") in ("http", "https") else "",
        port=int(raw["port"]) if isinstance(raw.get("port"), int) else 0,
        flow=_flow_of(raw.get("flow")),
        access_point=raw.get("access_point") is True,
    )


def _parked(state: str, rows: dict[str, Any]) -> list[Entry]:
    """The pending / stale entries of one section, each carrying the address it was saved under."""
    out: list[Entry] = []
    for host, raw in rows.items():
        found = str(raw.get("found_mac") or "") if isinstance(raw, dict) else ""
        parked = _entry_of(found, raw)
        if parked:
            parked.state, parked.host = state, host_key(str(host))
            out.append(parked)
    return out


def entries(states: tuple[str, ...] = ("ok",)) -> list[Entry]:
    """The stored logins in the given states, usable ones first (file order)."""
    data = load_file()
    out: list[Entry] = []
    if "ok" in states:
        usable = (_entry_of(str(m), r) for m, r in data["routers"].items())
        out += [e for e in usable if e and e.mac]
    for state in ("pending", "stale"):
        if state in states:
            out += _parked(state, data[state])
    return out


def entry(mac: str) -> Entry | None:
    """The usable login stored for the router with this MAC (any of its MACs, any spelling)."""
    if not mac or not is_mac(mac):
        return None
    wanted = normalize_mac(mac)
    return next((e for e in entries() if e.has_mac(wanted)), None)


def _named(stored: list[Entry], wanted: str) -> Entry | None:
    """The stored router a ``default`` value (a MAC in any spelling, or a name) names."""
    if not wanted:
        return None
    if is_mac(wanted):
        return next((e for e in stored if e.has_mac(normalize_mac(wanted))), None)
    return next((e for e in stored if e.name.casefold() == wanted.casefold()), None)


def default_id() -> str:
    """The MAC of the default router: ``default`` (a MAC or a name) when it names a stored
    router, else the only stored router, else '' (the caller falls back to the gateway)."""
    stored = entries()
    found = _named(stored, (load_file().get("default") or "").strip())
    if found:
        return found.mac
    # the only stored router, unless it is an access point / mesh node: that is never "the
    # router" the other commands should talk to (the gateway's MAC decides then)
    only = stored[0] if len(stored) == 1 else None
    return only.mac if only and not _is_access_point(only) else ""


def _is_access_point(found: Entry) -> bool:
    """A family that is always an access point, or a device that said it is one at login."""
    from .drivers import get  # lazy: the drivers package imports the HTTP layer

    if found.access_point:
        return True
    try:
        return bool(get(found.driver).access_point)
    except RouterCliError:
        return False


def entry_is_for(found: Entry, driver: str) -> bool:
    """Whether a file entry was saved for ``driver`` (an entry that names none is anyone's).

    A MAC identifies the box, but a hand-edited entry or a firmware swap can still leave an
    entry naming a driver that is not the one that answers: its user and password must not
    be tried on another family, where a few bad logins can lock the admin UI.
    """
    if not found.driver:
        return True
    from .drivers import ALIASES  # lazy: the drivers package imports the HTTP layer

    def canonical(name: str) -> str:
        return ALIASES.get(name.lower(), name.lower())

    return canonical(found.driver) == canonical(driver)


def password_for(mac: str, driver: str, user: str) -> str | None:
    """The file's password for the router with this MAC (if it was saved for this driver and
    the user matches), else the keyring's."""
    found = entry(mac)
    if found is None:
        return None
    if (
        found.password
        and entry_is_for(found, driver)
        and (not user or not found.username or found.username == user)
    ):
        return found.password
    return keyring_get(key_for(driver, found.mac, user))


def store(
    mac: str,
    driver: str,
    user: str,
    password: str,
    *,
    name: str = "",
    macs: tuple[str, ...] | list[str] = (),
    prefer: str = "file",
    make_default: bool = True,
    scheme: str = "",
    port: int = 0,
    flow: str = "",
    access_point: bool | None = None,
) -> tuple[str, Path]:
    """Save a router's login under its MAC; return (where the password went, the file path).

    ``macs`` are the other MACs it is known by; a record that already holds ``mac`` is the same
    box and is merged into this entry (its name is kept unless ``name`` is given). A MAC that
    another stored router owns is dropped from ``macs``. The default changes only when
    ``make_default`` says so (:func:`default_id` finds one otherwise). ``scheme`` / ``port`` are
    the endpoint the login succeeded on; left out, a re-login keeps the one already stored.
    ``flow`` is the login flow it succeeded with (ASUS: ``legacy`` / ``v2``); left out, a re-login
    for the same driver keeps the one already stored. ``access_point`` is what the device itself
    said about its role (a repeater is never the default router); ``None`` keeps the stored one."""
    if prefer not in ("file", "keyring"):
        raise UsageError(what=f"unknown store {prefer!r}", why="", how="use file or keyring")
    primary = normalize_mac(mac)
    with locked():
        return _store(
            primary,
            driver,
            user,
            password,
            name,
            macs,
            prefer,
            make_default,
            (scheme, port),
            flow,
            access_point,
        )


def _owned_by_others(data: dict[str, Any], mine: str) -> set[str]:
    """The MACs of every stored router except the one that holds ``mine``."""
    out: set[str] = set()
    for key, raw in data["routers"].items():
        other = _entry_of(str(key), raw)
        if other and mine not in other.macs:
            out.update(other.macs)
    return out


def _absorb(data: dict[str, Any], primary: str) -> tuple[list[str], Entry | None]:
    """Remove the record that already holds ``primary`` (a re-login of the same router) and
    return its MACs and the old entry, to be carried into the new one."""
    macs: list[str] = []
    prior: Entry | None = None
    for key, raw in list(data["routers"].items()):
        old = _entry_of(str(key), raw)
        if old and primary in old.macs:
            macs += old.macs
            prior = prior or old
            del data["routers"][key]
            if data.get("default") == key:
                data["default"] = primary
    return macs, prior


def _endpoint_fields(endpoint: tuple[str, int], prior: Entry | None) -> dict[str, Any]:
    """The ``scheme`` / ``port`` of a record: the endpoint given, else the one already stored."""
    scheme, port = endpoint if endpoint[0] else ((prior.scheme, prior.port) if prior else ("", 0))
    if not scheme:
        return {}
    return {"scheme": scheme, **({"port": port} if port else {})}


def _device_fields(
    driver: str, flow: str, access_point: bool | None, prior: Entry | None
) -> dict[str, Any]:
    """The ``flow`` / ``access_point`` of a record: what the login just learned, else what the
    same driver's earlier record said (another family at the same MAC is another device)."""
    same = prior if prior and prior.driver == driver else None
    out: dict[str, Any] = {}
    if kept := _flow_of(flow) or (same.flow if same else ""):
        out["flow"] = kept
    if access_point or (access_point is None and same and same.access_point):
        out["access_point"] = True
    return out


def _put_secret(driver: str, primary: str, user: str, password: str) -> str:
    """Put the password where the user chose (the record for the file, else the OS keyring);
    return where it went."""
    keyring = available_keyring()
    if keyring is None:
        raise UsageError(
            what="no OS keyring is available",
            why="no Secret Service (secret-tool + D-Bus session), macOS keychain or Windows",
            how="use the default file store (omit --store)",
        )
    try:
        keyring.set(key_for(driver, primary, user), password)
    except (OSError, subprocess.SubprocessError) as exc:
        raise UsageError(
            what=f"the {keyring.name} keyring refused the password",
            why=str(exc),
            how="it may be locked; omit --store to use the file",
        ) from exc
    return keyring.name


def _store(
    primary: str,
    driver: str,
    user: str,
    password: str,
    name: str,
    macs: tuple[str, ...] | list[str],
    prefer: str,
    make_default: bool,
    endpoint: tuple[str, int],
    flow: str,
    access_point: bool | None,
) -> tuple[str, Path]:
    data = load_file()
    # A MAC another stored router already owns is not ours to claim on a device's say-so (a
    # router that reports another box's MAC must not take that box's login over); only the
    # record that holds our PRIMARY MAC is the same router and is merged.
    taken = _owned_by_others(data, primary)
    mine = [primary, *(m for m in (normalize_mac(x) for x in macs) if m not in taken)]
    merged_macs, prior = _absorb(data, primary)
    mine += merged_macs
    record: dict[str, Any] = {
        "name": name or (prior.name if prior else ""),
        "macs": list(dict.fromkeys(mine)),
        "driver": driver,
        "username": user,
    }
    record.update(_endpoint_fields(endpoint, prior))
    record.update(_device_fields(driver, flow, access_point, prior))
    where = "file"
    if prefer == "keyring":
        where = _put_secret(driver, primary, user, password)
    else:
        record["password"] = password
    data["routers"][primary] = record
    if make_default:
        data["default"] = primary
    return where, save_file(data)


def remember_macs(mac: str, macs: list[str] | tuple[str, ...]) -> None:
    """Add MACs a router turned out to have (radios, other interfaces) to its stored entry."""
    found = entry(mac)
    if found is None:
        return
    extra = [normalize_mac(m) for m in macs if is_mac(m)]
    if set(extra) <= set(found.macs):
        return
    with locked():
        data = load_file()
        raw = data["routers"].get(found.mac)
        if isinstance(raw, dict):
            taken = _owned_by_others(data, found.mac)
            raw["macs"] = list(dict.fromkeys([*found.macs, *(m for m in extra if m not in taken)]))
            save_file(data)


def remove(key: str) -> list[str]:
    """Forget a login: a router (by any of its MACs) or a pending / stale entry (by the old
    address it was saved under). Removes its file entry and any keyring item; returns what
    was removed."""
    with locked():
        return _remove(key)


def remove_stale(host: str, *, driver: str = "") -> list[str]:
    """Remove a stale entry left for ``host`` by another device, optionally for one driver.
    Pending and stored logins are never touched; returns what was removed."""
    wanted = host_address(host)
    with locked():
        data = load_file()
        keys = [
            stored
            for stored, raw in data["stale"].items()
            if host_address(str(stored)) == wanted
            and isinstance(raw, dict)
            and (not driver or str(raw.get("driver") or "") == driver)
        ]
        if not keys:
            return []
        found = [(key, data["stale"].pop(key)) for key in keys]
        removed = ["file"]
        save_file(data)
        for key, raw in found:
            removed = _forget_removed(
                removed,
                str(raw.get("driver", "")),
                str(key),
                str(raw.get("username", "")),
            )
        return removed


def _forget_removed(removed: list[str], driver: str, ident: str, user: str) -> list[str]:
    for store_ in keyring_stores():
        if store_.available():
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                if store_.delete(key_for(driver, ident, user)):
                    removed.append(store_.name)
    return removed


def _take_out(data: dict[str, Any], key: str) -> tuple[str, str, Any]:
    """Pop the entry ``key`` names from the document: (section, identity, the record)."""
    if is_mac(key):
        stored = entry(key)
        if stored:
            return "routers", stored.mac, data["routers"].pop(stored.mac, None)
        return "", "", None
    wanted = host_key(key)
    for section in ("pending", "stale"):
        for old_host in list(data[section]):
            if host_key(str(old_host)) == wanted:
                return section, str(old_host), data[section].pop(old_host)
    return "", "", None


def _remove(key: str) -> list[str]:
    data = load_file()
    section, ident, found = _take_out(data, key)
    if not isinstance(found, dict):
        return []
    removed = ["file"]
    default = str(data.get("default") or "")
    if section == "routers" and default in (ident, str(found.get("name", ""))):
        data["default"] = ""
    save_file(data)
    return _forget_removed(
        removed,
        str(found.get("driver", "")),
        ident,
        str(found.get("username", "")),
    )


# ── OS keyrings (optional) ───────────────────────────────────────────────────
class Store(Protocol):
    name: str

    def available(self) -> bool: ...
    def get(self, key: str) -> str | None: ...
    def set(self, key: str, secret: str) -> None: ...
    def delete(self, key: str) -> bool: ...


def _run(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=15, check=False)


class SecretToolStore:
    name = "secret-service"

    def available(self) -> bool:
        if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
            return False
        runtime = os.environ.get("XDG_RUNTIME_DIR", "")
        return bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")) or (
            bool(runtime) and Path(runtime, "bus").exists()
        )

    def get(self, key: str) -> str | None:
        result = _run(["secret-tool", "lookup", "service", SERVICE, "account", key])
        return result.stdout.rstrip("\n") if result.returncode == 0 and result.stdout else None

    def set(self, key: str, secret: str) -> None:
        result = _run(
            [
                "secret-tool",
                "store",
                f"--label={SERVICE} {key}",
                "service",
                SERVICE,
                "account",
                key,
            ],
            stdin=secret,
        )
        if result.returncode != 0:
            raise OSError(result.stderr.strip() or "secret-tool store failed")

    def delete(self, key: str) -> bool:
        return _run(["secret-tool", "clear", "service", SERVICE, "account", key]).returncode == 0


class KeychainStore:
    name = "macos-keychain"

    def available(self) -> bool:
        return sys.platform == "darwin" and bool(shutil.which("security"))

    def get(self, key: str) -> str | None:
        result = _run(["security", "find-generic-password", "-s", SERVICE, "-a", key, "-w"])
        return result.stdout.rstrip("\n") if result.returncode == 0 else None

    def set(self, key: str, secret: str) -> None:
        def q(text: str) -> str:
            return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

        # `security -i` reads the command from stdin, so the password never reaches argv.
        command = f"add-generic-password -U -s {q(SERVICE)} -a {q(key)} -w {q(secret)}\n"
        result = _run(["security", "-i"], stdin=command)
        if result.returncode != 0:
            raise OSError(result.stderr.strip() or "security add-generic-password failed")

    def delete(self, key: str) -> bool:
        return (
            _run(["security", "delete-generic-password", "-s", SERVICE, "-a", key]).returncode == 0
        )


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.c_void_p),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


def _advapi() -> Any:
    loader = getattr(ctypes, "WinDLL", ctypes.CDLL)
    return loader("advapi32")


class WindowsCredentialStore:
    """Windows Credential Manager via advapi32 (CredWriteW / CredReadW / CredDeleteW)."""

    name = "windows-credential-manager"

    def available(self) -> bool:
        return sys.platform == "win32"

    @staticmethod
    def _target(key: str) -> str:
        return f"{SERVICE}:{key}"

    def get(self, key: str) -> str | None:
        if not self.available():
            return None
        cred = ctypes.POINTER(_CREDENTIAL)()
        api = _advapi()
        if not api.CredReadW(self._target(key), 1, 0, ctypes.byref(cred)):
            return None
        try:
            blob = ctypes.string_at(cred.contents.CredentialBlob, cred.contents.CredentialBlobSize)
            return blob.decode("utf-16-le")
        finally:
            api.CredFree(cred)

    def set(self, key: str, secret: str) -> None:
        if not self.available():
            raise OSError("not Windows")
        blob = secret.encode("utf-16-le")
        buffer = ctypes.create_string_buffer(blob, len(blob))
        cred = _CREDENTIAL()
        cred.Type = 1  # CRED_TYPE_GENERIC
        cred.TargetName = self._target(key)
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buffer, ctypes.c_void_p).value
        cred.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE
        cred.UserName = key.rsplit(":", 1)[-1]
        if not _advapi().CredWriteW(ctypes.byref(cred), 0):
            raise OSError("CredWriteW failed")

    def delete(self, key: str) -> bool:
        if not self.available():
            return False
        return bool(_advapi().CredDeleteW(self._target(key), 1, 0))


def keyring_stores() -> list[Store]:
    return [SecretToolStore(), KeychainStore(), WindowsCredentialStore()]


def available_keyring() -> Store | None:
    for store_ in keyring_stores():
        if store_.available():
            return store_
    return None


def keyring_get(key: str) -> str | None:
    for store_ in keyring_stores():
        if store_.available():
            try:
                found = store_.get(key)
            except (OSError, subprocess.SubprocessError):
                found = None
            if found:
                return found
    return None
