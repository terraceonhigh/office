"""Approvals and audit store (SPEC 3.4, 3.5). Stdlib only: sqlite3.

One connection per call, so the Store is safe across threads, and several Store objects or
processes can share one file. Writes that must be atomic go through transaction(), which issues
BEGIN IMMEDIATE (one writer at a time; others wait up to busy_timeout). The audit table is
append-only: there is deliberately no API to update or delete audit rows.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

BUSY_TIMEOUT_MS = 2000

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  approval_id     TEXT PRIMARY KEY,
  request_hash    TEXT NOT NULL,
  policy_version  TEXT NOT NULL,
  actor           TEXT NOT NULL,
  subject         TEXT NOT NULL,
  target          TEXT NOT NULL,
  tool            TEXT NOT NULL,
  exposed_name    TEXT,
  arguments_json  TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN
                    ('pending','approved','rejected','consumed','expired','void')),
  created_at      REAL NOT NULL,
  expires_at      REAL NOT NULL,
  decided_at      REAL,
  approver        TEXT,
  consumed_at     REAL,
  reason          TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_open ON approvals(request_hash, policy_version)
  WHERE status IN ('pending','approved');
CREATE TABLE IF NOT EXISTS audit (
  audit_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts              REAL NOT NULL,
  actor           TEXT,
  subject         TEXT,
  approver        TEXT,
  session_id      TEXT,
  target          TEXT,
  tool            TEXT,
  exposed_name    TEXT,
  arguments_json  TEXT,
  request_hash    TEXT,
  policy_version  TEXT,
  verdict         TEXT NOT NULL CHECK (verdict IN ('allow','deny','pending')),
  reason          TEXT NOT NULL,
  approval_id     TEXT,
  cap_amount      REAL
);
CREATE INDEX IF NOT EXISTS audit_actor_ts ON audit(actor, ts);
"""

AUDIT_COLUMNS = ("ts", "actor", "subject", "approver", "session_id", "target", "tool", "exposed_name",
                 "arguments_json", "request_hash", "policy_version", "verdict", "reason", "approval_id",
                 "cap_amount")


class StoreUnavailable(RuntimeError):
    """The database can't be opened, or the Store was closed."""


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self._closed = False
        try:
            if not self.path.exists() and not self.path.is_symlink():
                # owner-only: the audit holds every call's arguments (SQLite gives -wal/-shm the same mode)
                try:
                    os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
                except FileExistsError:
                    pass                     # another Store or process created it first
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(SCHEMA)
            finally:
                conn.close()
        except (sqlite3.Error, OSError) as e:
            raise StoreUnavailable(f"cannot open gate store {self.path}: {e}") from e

    # -- plumbing ----------------------------------------------------------------------------------------------- #
    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise StoreUnavailable("store is closed")
        if self.path.is_dir():
            raise StoreUnavailable(f"{self.path} is a directory")
        conn = sqlite3.connect(str(self.path), timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA synchronous=FULL")
        except Exception:
            conn.close()
            raise
        return conn

    def _read(self, sql: str, params=()) -> list[dict]:
        conn = self._connect()
        try:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    def close(self) -> None:
        self._closed = True

    @contextmanager
    def transaction(self):
        """BEGIN IMMEDIATE ... COMMIT, or ROLLBACK on any exception (which is re-raised)."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            if conn.in_transaction:          # COMMIT itself failed
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            conn.close()

    # -- approvals ---------------------------------------------------------------------------------------------- #
    def approval(self, approval_id, *, conn=None) -> dict | None:
        sql, params = "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
        if conn is not None:
            self._check_open()
            row = conn.execute(sql, params).fetchone()
            return dict(row) if row else None
        rows = self._read(sql, params)
        return rows[0] if rows else None

    def approvals(self, actor=None, status=None) -> list[dict]:
        where, params = [], []
        if actor is not None:
            where.append("actor = ?")
            params.append(actor)
        if status is not None:
            where.append("status = ?")
            params.append(status)
        sql = "SELECT * FROM approvals" + (" WHERE " + " AND ".join(where) if where else "")
        return self._read(sql + " ORDER BY created_at, rowid", params)

    # -- audit -------------------------------------------------------------------------------------------------- #
    def audit(self, actor=None) -> list[dict]:
        if actor is None:
            return self._read("SELECT * FROM audit ORDER BY audit_id")
        return self._read("SELECT * FROM audit WHERE actor = ? ORDER BY audit_id", (actor,))

    def append_audit(self, row: dict, *, conn=None) -> int:
        unknown = set(row) - set(AUDIT_COLUMNS)
        if unknown:
            raise ValueError(f"unknown audit columns: {sorted(unknown)}")
        values = tuple(row.get(c) for c in AUDIT_COLUMNS)
        sql = f"INSERT INTO audit ({','.join(AUDIT_COLUMNS)}) VALUES ({','.join('?' * len(AUDIT_COLUMNS))})"
        if conn is not None:
            self._check_open()
            return conn.execute(sql, values).lastrowid
        with self.transaction() as c:
            return c.execute(sql, values).lastrowid

    def _check_open(self) -> None:
        if self._closed:
            raise StoreUnavailable("store is closed")
