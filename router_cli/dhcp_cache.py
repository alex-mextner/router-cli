"""Source-owned DHCP snapshots, separate from gateway polls and LAN presence."""

from __future__ import annotations

import json
import sqlite3
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .dhcp_source import Record, Snapshot

SCHEMA = """
CREATE TABLE IF NOT EXISTS dhcp_sources (
    name TEXT PRIMARY KEY, refreshed_at TEXT, attempted_at TEXT, error TEXT, warnings TEXT
);
CREATE TABLE IF NOT EXISTS dhcp_records (
    source TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL, hostname TEXT,
    kind TEXT NOT NULL, expiry INTEGER,
    PRIMARY KEY (source, mac, ip, kind)
);
"""


@dataclass
class Hint:
    ip: str | None = None
    reserved_ip: str | None = None
    names: list[str] = field(default_factory=list)
    ambiguous: bool = False


class DhcpCache:
    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def replace(self, name: str, snapshot: Snapshot, at: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM dhcp_records WHERE source = ?", (name,))
            self.db.executemany(
                "INSERT INTO dhcp_records(source, mac, ip, hostname, kind, expiry) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(name, r.mac, r.ip, r.hostname, r.kind, r.expiry) for r in snapshot.records],
            )
            self.db.execute(
                "INSERT INTO dhcp_sources(name, refreshed_at, attempted_at, error, warnings) "
                "VALUES (?, ?, ?, NULL, ?) ON CONFLICT(name) DO UPDATE SET "
                "refreshed_at=excluded.refreshed_at, attempted_at=excluded.attempted_at, "
                "error=NULL, warnings=excluded.warnings",
                (name, at, at, json.dumps(snapshot.warnings)),
            )

    def failed(self, name: str, error: str, at: str) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO dhcp_sources(name, attempted_at, error, warnings) "
                "VALUES (?, ?, ?, '[]') "
                "ON CONFLICT(name) DO UPDATE SET attempted_at=excluded.attempted_at, "
                "error=excluded.error",
                (name, at, error),
            )

    def remove(self, name: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM dhcp_records WHERE source = ?", (name,))
            self.db.execute("DELETE FROM dhcp_sources WHERE name = ?", (name,))

    def reconcile(self, configured: set[str]) -> None:
        for row in self.db.execute("SELECT name FROM dhcp_sources").fetchall():
            if row["name"] not in configured:
                self.remove(str(row["name"]))

    def status(self, name: str) -> dict[str, Any]:
        row = self.db.execute("SELECT * FROM dhcp_sources WHERE name = ?", (name,)).fetchone()
        refreshed = row["refreshed_at"] if row else None
        age = time.time() - datetime.fromisoformat(refreshed).timestamp() if refreshed else None
        return {
            "refreshed_at": refreshed,
            "attempted_at": row["attempted_at"] if row else None,
            "stale": age is None or age > 900 or age < -60 or row["error"] is not None,
            "error": row["error"] if row else None,
            "warnings": json.loads(row["warnings"] or "[]") if row else [],
        }

    def snapshot(self, name: str) -> Snapshot:
        records = [
            Record(str(r["mac"]), str(r["ip"]), r["hostname"], str(r["kind"]), r["expiry"])
            for r in self.db.execute(
                "SELECT * FROM dhcp_records WHERE source = ? ORDER BY mac, ip, kind", (name,)
            )
        ]
        return Snapshot(records, self.status(name)["warnings"])

    def hints(self, at: int | None = None) -> dict[str, Hint]:
        """Current lease/reservation identities; no online or first/last-seen claims.

        Conflicting addresses from different sources have no preferred winner. Names
        remain useful selectors, but the ambiguous address is not supplied as a hint.
        """
        at = int(time.time()) if at is None else at
        leases: dict[str, set[str]] = defaultdict(set)
        reservations: dict[str, set[str]] = defaultdict(set)
        names: dict[str, list[str]] = defaultdict(list)
        for row in self.db.execute(
            "SELECT r.* FROM dhcp_records r JOIN dhcp_sources s ON s.name = r.source "
            "ORDER BY s.refreshed_at DESC, r.source, r.kind, r.mac, r.ip"
        ):
            r = Record(row["mac"], row["ip"], row["hostname"], row["kind"], row["expiry"])
            if not r.valid(at):
                continue
            target = reservations if r.kind == "reservation" else leases
            target[r.mac].add(r.ip)
            if r.hostname and r.hostname not in names[r.mac]:
                names[r.mac].append(r.hostname)
        return {
            mac: Hint(
                ip=next(iter(leases[mac])) if len(leases[mac]) == 1 else None,
                reserved_ip=next(iter(reservations[mac])) if len(reservations[mac]) == 1 else None,
                names=names[mac],
                ambiguous=len(leases[mac]) > 1 or (not leases[mac] and len(reservations[mac]) > 1),
            )
            for mac in leases.keys() | reservations.keys()
        }

    def address_claims(self, at: int | None = None) -> dict[str, set[str]]:
        """Valid dynamic leases win over reservation-only claims for an address."""
        at = int(time.time()) if at is None else at
        leases: dict[str, set[str]] = defaultdict(set)
        reserved: dict[str, set[str]] = defaultdict(set)
        for r in self.db.execute("SELECT * FROM dhcp_records"):
            record = Record(r["mac"], r["ip"], r["hostname"], r["kind"], r["expiry"])
            if record.valid(at):
                target = leases if record.kind == "dynamic" else reserved
                target[record.ip].add(record.mac)
        return {ip: leases.get(ip) or reserved[ip] for ip in leases.keys() | reserved.keys()}

    def conflicts(self, at: int | None = None) -> list[dict[str, Any]]:
        at = int(time.time()) if at is None else at
        leases: dict[str, set[str]] = defaultdict(set)
        reserved: dict[str, set[str]] = defaultdict(set)
        for r in self.db.execute("SELECT * FROM dhcp_records"):
            record = Record(r["mac"], r["ip"], r["hostname"], r["kind"], r["expiry"])
            if record.valid(at):
                target = leases if record.kind == "dynamic" else reserved
                target[record.mac].add(record.ip)
        # A new reservation can legitimately differ from the still-current lease.
        addresses = {
            mac: leases.get(mac) or reserved[mac] for mac in leases.keys() | reserved.keys()
        }
        return [
            {"mac": mac, "ips": sorted(ips)}
            for mac, ips in sorted(addresses.items())
            if len(ips) > 1
        ] + [
            {"ip": ip, "macs": sorted(macs)}
            for ip, macs in sorted(self.address_claims(at).items())
            if len(macs) > 1
        ]
