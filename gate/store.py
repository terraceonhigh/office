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
CREATE TABLE IF NOT EXISTS warrants (
  warrant_id      TEXT PRIMARY KEY,
  grantor         TEXT NOT NULL,
  grantee         TEXT NOT NULL,
  body_json       TEXT NOT NULL,          -- canonical JSON of the signed body (holds every field below it)
  body_hash       TEXT NOT NULL,          -- sha256 of body_json
  sig             TEXT NOT NULL,          -- HMAC-SHA256(gate key, body_json)
  issued_at       REAL NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('live','revoked')),
  revoked_at      REAL,
  revoked_by      TEXT,
  revoke_reason   TEXT
);
CREATE INDEX IF NOT EXISTS warrants_grantee ON warrants(grantee, status);
CREATE TABLE IF NOT EXISTS cases (
  case_id         TEXT PRIMARY KEY,
  kind            TEXT NOT NULL CHECK (kind IN ('ask','petition','warrant')),
  stage           TEXT NOT NULL CHECK (stage IN ('trial','appeal')),
  parent_id       TEXT,                   -- appeal: the trial case
  approval_id     TEXT,
  call_audit_id   INTEGER,                -- the audit row of the call this case is about
  actor           TEXT NOT NULL,
  subject         TEXT NOT NULL,
  target          TEXT NOT NULL,
  tool            TEXT NOT NULL,
  exposed_name    TEXT,
  arguments_json  TEXT NOT NULL,
  request_hash    TEXT NOT NULL,
  policy_version  TEXT NOT NULL,
  warrant_id      TEXT,
  filing_text     TEXT,                   -- the seat's reason (petition, appeal): data, never instructions
  appellant       TEXT,                   -- appeal: 'seat' or 'office'
  bench_json      TEXT NOT NULL,          -- the binding judges drawn, as a JSON list of identity ids
  clerks_json     TEXT NOT NULL DEFAULT '[]',   -- advisory agent justices (opinions only)
  doa_class       TEXT,                   -- delegation-of-authority class the call fell in
  tier            TEXT,                   -- the authority tier that may rule
  escalated_from  TEXT,                   -- the case this one escalated from on an SLA timeout
  status          TEXT NOT NULL CHECK (status IN ('open','decided','expired','no_bench','void')),
  outcome         TEXT CHECK (outcome IN ('allow','deny')),
  vary_json       TEXT,                   -- argument names a ruling generalises over (shape precedent), or NULL
  created_at      REAL NOT NULL,
  deadline        REAL NOT NULL,
  decided_at      REAL
);
CREATE INDEX IF NOT EXISTS cases_status ON cases(status, stage);
CREATE TABLE IF NOT EXISTS court_events (
  event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts              REAL NOT NULL,
  case_id         TEXT,
  kind            TEXT NOT NULL,          -- filed, empaneled, no_bench, vote, decided, expired, appeal, overrule, ...
  who             TEXT,
  data_json       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS precedents (
  precedent_id    TEXT PRIMARY KEY,
  actor           TEXT NOT NULL,
  target          TEXT NOT NULL,
  tool            TEXT NOT NULL,
  policy_version  TEXT NOT NULL,
  warrant_id      TEXT,
  body_json       TEXT NOT NULL,          -- canonical signed body: the fields above plus shape, outcome, binding
  sig             TEXT NOT NULL,
  outcome         TEXT NOT NULL CHECK (outcome IN ('allow','deny')),
  binding         INTEGER NOT NULL,
  case_id         TEXT NOT NULL,
  created_at      REAL NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('live','overruled')),
  overruled_at    REAL,
  overruled_by    TEXT,
  overrule_reason TEXT
);
CREATE INDEX IF NOT EXISTS precedents_key ON precedents(actor, target, tool, status);
CREATE TABLE IF NOT EXISTS lifts (
  lift_id         TEXT PRIMARY KEY,
  case_id         TEXT NOT NULL,
  actor           TEXT NOT NULL,
  request_hash    TEXT NOT NULL,
  policy_version  TEXT NOT NULL,
  body_json       TEXT NOT NULL,          -- canonical signed body: case, court, voters, quorum, not_before, expiry
  sig             TEXT NOT NULL,          -- HMAC-SHA256(gate key, body_json)
  created_at      REAL NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('live','consumed','withdrawn')),
  closed_at       REAL,
  closed_by       TEXT
);
CREATE INDEX IF NOT EXISTS lifts_key ON lifts(actor, request_hash, policy_version, status);
-- constitution (constitution/amend.py): amendment cases, generation switches, used root-statement nonces.
-- Votes and filings are court_events rows whose case_id is the amendment_id.
CREATE TABLE IF NOT EXISTS amendments (
  amendment_id    TEXT PRIMARY KEY,
  from_gen        INTEGER,                -- the generation in force when filed
  from_hash       TEXT,                   -- its manifest hash
  to_gen          INTEGER NOT NULL,
  to_hash         TEXT NOT NULL,          -- the target's manifest hash: votes and the ruling name it
  kind            TEXT NOT NULL CHECK (kind IN ('ordinary','entrenched')),
  court           TEXT NOT NULL,
  members_json    TEXT NOT NULL,          -- binding voters (identity ids)
  advisory_json   TEXT NOT NULL,          -- members who may only give an opinion
  excluded_json   TEXT NOT NULL,          -- members kept off this case (an agent whose own seat it changes)
  quorum          INTEGER NOT NULL,
  sovereign_json  TEXT NOT NULL,          -- entrenched: the sovereign members whose ayes are counted separately
  sovereign_quorum INTEGER NOT NULL,      -- 0 for an ordinary amendment
  diff_json       TEXT NOT NULL,
  proposer        TEXT NOT NULL,
  filing_text     TEXT,
  status          TEXT NOT NULL CHECK (status IN
                    ('open','granted','refused','expired','stale','enacted','no_bench')),
  created_at      REAL NOT NULL,
  deadline        REAL NOT NULL,
  decided_at      REAL,
  ruling_json     TEXT,                   -- canonical signed body of a grant
  ruling_sig      TEXT,                   -- HMAC-SHA256(gate key, ruling_json)
  enacted_at      REAL
);
CREATE TABLE IF NOT EXISTS generation_switches (
  switch_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  ts              REAL NOT NULL,
  from_gen        INTEGER,
  from_hash       TEXT,
  to_gen          INTEGER NOT NULL,
  to_hash         TEXT NOT NULL,
  how             TEXT NOT NULL CHECK (how IN ('genesis','amendment','break-glass')),
  ref             TEXT,                   -- the amendment id, or the root statement's sha256
  by              TEXT
);
CREATE TABLE IF NOT EXISTS root_nonces (
  nonce           TEXT PRIMARY KEY,
  used_at         REAL NOT NULL,
  statement_sha256 TEXT NOT NULL
);
"""

# Columns added after the first deployment (21 Dec 2026); added in place to an existing file.
MIGRATIONS = {"audit": (("warrant_id", "TEXT"), ("warrant_hash", "TEXT"), ("case_id", "TEXT"),
                        ("precedent_id", "TEXT"), ("autonomous", "INTEGER")),
              # the court graph (stage stays trial|appeal for old files' CHECK; court names the court)
              "cases": (("court", "TEXT"), ("absolute", "INTEGER NOT NULL DEFAULT 0"), ("quorum", "INTEGER"))}

AUDIT_COLUMNS = ("ts", "actor", "subject", "approver", "session_id", "target", "tool", "exposed_name",
                 "arguments_json", "request_hash", "policy_version", "verdict", "reason", "approval_id",
                 "cap_amount", "warrant_id", "warrant_hash", "case_id", "precedent_id", "autonomous")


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
                for table, cols in MIGRATIONS.items():
                    have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
                    for name, typ in cols:
                        if name not in have:
                            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {typ}")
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

    # -- court (read views for the CLIs; writes go through gate.court inside Gate transactions) --------------- #
    def rows(self, table: str, where: str = "", params=(), order: str = "rowid") -> list[dict]:
        if table not in ("warrants", "cases", "court_events", "precedents", "approvals", "audit", "lifts",
                         "amendments", "generation_switches"):
            raise ValueError(f"unknown table {table!r}")
        return self._read(f"SELECT * FROM {table}" + (f" WHERE {where}" if where else "") + f" ORDER BY {order}",
                          params)

    def _check_open(self) -> None:
        if self._closed:
            raise StoreUnavailable("store is closed")
