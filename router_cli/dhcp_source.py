"""Read-only dnsmasq IPv4 sources. No daemon commands, includes, or DHCP writes.

Only literal files are read. SSH uses the user's existing OpenSSH profile and trust
store; the remote host needs Python 3. Configuration contains paths, never credentials.
"""

from __future__ import annotations

import json
import os
import re
import selectors
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ._errors import MissingDependencyError, NetworkError, RouterError, UsageError
from .config import config_dir
from .models import Lease, is_ipv4, normalize_mac

MAX_FILE_BYTES = 524288
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
READ_TIMEOUT = 15.0
_SOURCE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
_SSH_TARGET = re.compile(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*\Z")
_HOSTNAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}\Z")
_DURATION = re.compile(r"(?:[0-9]+[smhdw]?|infinite)\Z")
_ETHERNET_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
_OTHER_HARDWARE = re.compile(r"[0-9a-fA-F]{2}-(?:[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})*)?\Z")
_GENERATION = re.compile(r"[0-9a-f]{32}\Z")


@dataclass(frozen=True)
class Source:
    name: str
    lease_file: str
    config_file: str | None = None
    ssh: str | None = None
    generation: str = ""

    def validate(self) -> None:
        if not _SOURCE_NAME.fullmatch(self.name):
            raise UsageError("invalid DHCP source name", "use letters, digits, _ or -", "")
        if self.ssh is not None and not _SSH_TARGET.fullmatch(self.ssh):
            raise UsageError(
                "invalid SSH destination",
                "expected an existing host alias or user@host",
                "configure ports and identities in ~/.ssh/config",
            )
        if self.generation and not _GENERATION.fullmatch(self.generation):
            raise UsageError("invalid source generation", "", "recreate the source definition")
        for path in (self.lease_file, self.config_file):
            if path is not None and (
                not (path.startswith("/") if self.ssh else Path(path).is_absolute())
                or len(path) > 4096
                or any(ord(c) < 32 or ord(c) == 127 for c in path)
            ):
                raise UsageError("invalid source path", "a literal absolute path is required", "")


@dataclass(frozen=True)
class Record:
    mac: str
    ip: str
    hostname: str | None
    kind: str
    expiry: int | None = None

    def valid(self, at: int) -> bool:
        return (
            self.kind == "reservation"
            or self.expiry == 0
            or (self.expiry is not None and self.expiry > at)
        )


@dataclass
class Snapshot:
    records: list[Record]
    warnings: list[str]

    def leases(self, at: int | None = None) -> list[Lease]:
        at = int(time.time()) if at is None else at
        dynamic = {(r.mac, r.ip): r for r in self.records if r.kind == "dynamic"}
        reserved = {(r.mac, r.ip): r for r in self.records if r.kind == "reservation"}
        result: list[Lease] = []
        for key in sorted(dynamic.keys() | reserved.keys()):
            lease, reservation = dynamic.get(key), reserved.get(key)
            expiry = lease.expiry if lease else None
            result.append(
                Lease(
                    mac=key[0],
                    ip=key[1],
                    hostname=(reservation.hostname if reservation else None)
                    or (lease.hostname if lease else None),
                    kind="reservation" if reservation else "dynamic",
                    expires=datetime.fromtimestamp(expiry, UTC).isoformat() if expiry else None,
                    active=bool(lease and lease.valid(at)),
                )
            )
        return result


def _malformed(kind: str, line: int) -> RouterError:
    return RouterError(
        f"malformed dnsmasq {kind} at line {line}",
        "the file is incomplete or not a supported dnsmasq IPv4 file",
        "verify the configured file; the previous inventory snapshot was not replaced",
    )


def parse(leases: str, configuration: str | None) -> Snapshot:
    records: dict[tuple[str, str, str], Record] = {}
    warnings: list[str] = []
    for number, line in enumerate(leases.splitlines(), 1):
        fields = line.split()
        if not fields or line.lstrip().startswith("#"):
            continue
        if fields[0] == "duid" or (len(fields) >= 3 and ":" in fields[2]):
            warnings.append(f"leases line {number}: DHCPv6 entry omitted")
            continue
        if len(fields) != 5 or not fields[0].isdigit():
            raise _malformed("lease", number)
        expiry = int(fields[0])
        if not is_ipv4(fields[2]) or expiry > 253402300799:
            raise _malformed("lease", number)
        if _OTHER_HARDWARE.fullmatch(fields[1]):
            warnings.append(f"leases line {number}: non-Ethernet hardware entry omitted")
            continue
        if not _ETHERNET_MAC.fullmatch(fields[1]):
            raise _malformed("hardware address", number)
        hostname = None if fields[3] == "*" else fields[3]
        if hostname is not None and not _HOSTNAME.fullmatch(hostname):
            raise _malformed("hostname", number)
        record = Record(normalize_mac(fields[1]), fields[2], hostname, "dynamic", expiry)
        record_key = (record.mac, record.ip, record.kind)
        if record_key in records and records[record_key] != record:
            raise _malformed("duplicate lease", number)
        records[record_key] = record

    if configuration is None:
        warnings.append("no config file configured: reservations were not read")
    else:
        for number, raw in enumerate(configuration.splitlines(), 1):
            line = re.split(r"\s+#", raw, maxsplit=1)[0].strip()
            if not line or line.startswith("#"):
                continue
            key, _, value = line.partition("=")
            key = key.strip().removeprefix("--")
            if key in {
                "conf-file",
                "conf-dir",
                "conf-script",
                "dhcp-hostsfile",
                "dhcp-hostsdir",
                "read-ethers",
            }:
                warnings.append(
                    f"config line {number}: {key} is not followed; reservations partial"
                )
                continue
            if key != "dhcp-host":
                continue
            # Quoting, escaped values and condition tags need dnsmasq's own matching
            # semantics; do not reinterpret them as unconditional MAC reservations.
            # dnsmasq permits a trailing comment separated by whitespace. A
            # quote/escape before the comment still makes the directive unsupported.
            tokens = [s.strip() for s in value.split(",")]
            if "ignore" in tokens:
                continue
            if any(c in value for c in ("'", '"', "\\", "#")) or any(
                t.startswith(("tag:", "id:")) for t in tokens
            ):
                warnings.append(f"config line {number}: conditional/quoted host entry omitted")
                continue
            macs = sorted({normalize_mac(t) for t in tokens if _ETHERNET_MAC.fullmatch(t)})
            ips = [t for t in tokens if is_ipv4(t)]
            other = [
                t
                for t in tokens
                if not _ETHERNET_MAC.fullmatch(t)
                and not is_ipv4(t)
                and not t.startswith("set:")
                and not _DURATION.fullmatch(t)
            ]
            if not ips and macs and not other:
                continue  # A tag-only host directive is not an address reservation.
            if len(macs) > 1:
                warnings.append(f"config line {number}: shared multi-MAC reservation omitted")
                continue
            if (
                not macs
                or len(ips) != 1
                or len(other) > 1
                or (other and not _HOSTNAME.fullmatch(other[0]))
            ):
                warnings.append(f"config line {number}: unsupported host entry omitted")
                continue
            for mac in macs:
                record = Record(mac, ips[0], other[0] if other else None, "reservation")
                records[(mac, record.ip, record.kind)] = record
    return Snapshot(list(records.values()), warnings)


def _config_path() -> Path:
    return config_dir() / "dhcp-sources.json"


@contextmanager
def config_lock() -> Iterator[None]:
    """Serialize source changes and refresh commits, including on Windows."""
    directory = config_dir()
    lock_path = directory / "dhcp-sources.lock"
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as exc:
        raise UsageError("cannot open DHCP source lock", str(exc), "check permissions") from exc
    try:
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
        deadline = time.monotonic() + 20.0
        while True:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise UsageError("DHCP source configuration is busy", "", "try again") from None
                time.sleep(0.1)
        yield
    except OSError as exc:
        raise UsageError(
            "DHCP source configuration operation failed", str(exc), "check permissions"
        ) from exc
    finally:
        os.close(fd)


def load_sources() -> dict[str, Source]:
    path = _config_path()
    try:
        if not path.exists():
            return {}
        if sys.platform != "win32" and path.stat().st_mode & 0o077:
            raise UsageError("DHCP source configuration is not private", "", f"chmod 600 {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or set(raw) != {"version", "sources"} or raw["version"] != 1:
            raise ValueError("expected version 1 and sources object")
        if not isinstance(raw["sources"], dict):
            raise ValueError("sources must be an object")
        sources: dict[str, Source] = {}
        for name, item in raw["sources"].items():
            if not isinstance(item, dict) or set(item) - {
                "lease_file",
                "config_file",
                "ssh",
                "generation",
            }:
                raise ValueError("unknown source fields")
            if not isinstance(item.get("lease_file"), str) or any(
                item.get(k) is not None and not isinstance(item[k], str)
                for k in ("config_file", "ssh", "generation")
            ):
                raise ValueError("source paths and SSH destination must be strings")
            source = Source(
                name,
                item["lease_file"],
                item.get("config_file"),
                item.get("ssh"),
                item.get("generation") or "",
            )
            source.validate()
            sources[name] = source
        return sources
    except (OSError, ValueError) as exc:
        raise UsageError(
            "cannot read DHCP source configuration", str(exc), f"repair {path}"
        ) from exc


def save_sources(sources: dict[str, Source]) -> None:
    """Atomic 0600 replacement; callers hold config_lock."""
    path = _config_path()
    data = {
        "version": 1,
        "sources": {
            name: {k: v for k, v in asdict(source).items() if k != "name"}
            for name, source in sorted(sources.items())
        },
    }
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".dhcp-sources-", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise UsageError(
            "cannot save DHCP source configuration", str(exc), "check permissions"
        ) from exc
    finally:
        if temporary is not None and os.path.exists(temporary):
            os.unlink(temporary)


def _read_local(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            raise ValueError("expected a regular file of at most 512 KiB")
        data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError("source file exceeds 512 KiB")
        return data.decode("utf-8")


# Constant code, not configurable commands. Paths travel as one quoted JSON argument.
_REMOTE_READER = """
import json, os, stat, sys
limit = 524288
result = []
try:
    for path in json.loads(sys.argv[1]):
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_size > limit:
                raise ValueError()
            data = f.read(limit + 1)
            if len(data) > limit:
                raise ValueError()
            result.append(data.decode("utf-8"))
    print(json.dumps(result))
except (OSError, ValueError):
    sys.exit(20)
""".strip()


def ssh_command(source: Source) -> list[str]:
    source.validate()
    assert source.ssh is not None
    paths = [source.lease_file] + ([source.config_file] if source.config_file else [])
    remote = "python3 -c " + shlex.quote(_REMOTE_READER) + " " + shlex.quote(json.dumps(paths))
    return [
        "ssh",
        "-T",
        "-S",
        "none",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "RemoteCommand=none",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "ServerAliveInterval=3",
        "-o",
        "ServerAliveCountMax=2",
        "--",
        source.ssh,
        remote,
    ]


def _run_ssh(command: list[str]) -> bytes:
    """Bound both output streams while running, and always reap the child."""
    if sys.platform == "win32":
        raise UsageError(
            "SSH DHCP sources require Unix",
            "pipe polling uses POSIX selectors",
            "use a local file source on Windows",
        )
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    except FileNotFoundError as exc:
        raise MissingDependencyError("OpenSSH client is missing", "", "install ssh") from exc
    except OSError as exc:
        raise NetworkError("could not start SSH", str(exc), "check the SSH client") from exc
    stdout = bytearray()
    size = 0
    deadline = time.monotonic() + READ_TIMEOUT
    try:
        assert process.stdout is not None and process.stderr is not None
        with selectors.DefaultSelector() as poll:
            poll.register(process.stdout, selectors.EVENT_READ, True)
            poll.register(process.stderr, selectors.EVENT_READ, False)
            while poll.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise NetworkError(
                        "DHCP source SSH read timed out",
                        "",
                        "check the saved SSH profile and source host",
                    )
                for key, _ in poll.select(min(remaining, 0.5)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        poll.unregister(key.fileobj)
                        continue
                    size += len(chunk)
                    if size > MAX_OUTPUT_BYTES:
                        raise RouterError(
                            "DHCP source output exceeds 8 MiB", "", "verify the configured files"
                        )
                    if key.data:
                        stdout.extend(chunk)
        try:
            code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise NetworkError(
                "DHCP source SSH read timed out", "", "check the source host"
            ) from exc
        if code:
            raise NetworkError(
                f"DHCP source SSH read failed (exit {code})",
                "authentication, host trust, remote Python or file access failed",
                "verify the existing SSH profile and readable source paths",
            )
        return bytes(stdout)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()


def read_source(source: Source) -> Snapshot:
    source.validate()
    paths = [source.lease_file] + ([source.config_file] if source.config_file else [])
    try:
        if source.ssh:
            raw: Any = json.loads(_run_ssh(ssh_command(source)))
            if (
                not isinstance(raw, list)
                or len(raw) != len(paths)
                or not all(
                    isinstance(value, str) and len(value.encode("utf-8")) <= MAX_FILE_BYTES
                    for value in raw
                )
            ):
                raise ValueError("unexpected remote file response")
            files: list[str] = raw
        else:
            files = [_read_local(path) for path in paths]
        return parse(files[0], files[1] if source.config_file else None)
    except (OSError, ValueError) as exc:
        raise RouterError(
            f"cannot read dnsmasq source {source.name!r}",
            str(exc),
            "verify the literal file paths and read permissions; previous cache is unchanged",
        ) from exc
