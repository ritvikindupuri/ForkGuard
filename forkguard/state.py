"""Durable lifecycle state machine backed by SQLite in WAL mode.

Every sandbox row carries a version. State changes are optimistic:
UPDATE ... WHERE id = ? AND version = ?; a zero rowcount means another
writer won the race (VersionConflict).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager

from .errors import InvalidTransition, NotFound, VersionConflict

STATES = ("CREATED", "RUNNING", "PAUSED", "QUARANTINED", "DESTROYED")

TRANSITIONS = {
    "CREATED": {"RUNNING", "DESTROYED"},
    "RUNNING": {"PAUSED", "QUARANTINED", "DESTROYED"},
    "PAUSED": {"RUNNING", "QUARANTINED", "DESTROYED"},
    "QUARANTINED": {"DESTROYED"},
    "DESTROYED": set(),
}

JSON_COLS = ("lowers", "env", "policy", "canaries", "placeholders", "limits")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sandboxes (
  id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 0,
  parent_id TEXT,
  forked_from_snapshot TEXT,
  baseline_snapshot TEXT,
  forensic_snapshot TEXT,
  backend TEXT,
  runtime_pid INTEGER,
  runtime_start TEXT,
  pgid INTEGER,
  lowers TEXT NOT NULL DEFAULT '[]',
  env TEXT NOT NULL DEFAULT '{}',
  policy TEXT NOT NULL DEFAULT '{}',
  canaries TEXT NOT NULL DEFAULT '{}',
  placeholders TEXT NOT NULL DEFAULT '{}',
  proxy_token TEXT,
  deny_count INTEGER NOT NULL DEFAULT 0,
  limits TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY,
  sandbox_id TEXT NOT NULL,
  parent_snapshot TEXT,
  layers TEXT NOT NULL,
  manifest TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  sandbox_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS egress_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  sandbox_id TEXT NOT NULL,
  method TEXT,
  host TEXT,
  path TEXT,
  decision TEXT NOT NULL,
  reason TEXT,
  injected TEXT,
  canary_hit TEXT
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  sandbox_id TEXT,
  kind TEXT NOT NULL,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS idempotency (
  scope TEXT NOT NULL,
  key TEXT NOT NULL,
  response TEXT,
  created_at REAL NOT NULL,
  PRIMARY KEY (scope, key)
);
CREATE TABLE IF NOT EXISTS upstreams (
  host TEXT PRIMARY KEY,
  target TEXT NOT NULL
);
"""


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _rows(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    # ---- sandboxes -----------------------------------------------------
    def insert_sandbox(self, rec: dict) -> dict:
        now = time.time()
        rec = dict(rec)
        rec.setdefault("id", new_id("sb"))
        rec.setdefault("state", "CREATED")
        rec.setdefault("version", 0)
        rec["created_at"] = rec["updated_at"] = now
        for k in JSON_COLS:
            if k in rec and not isinstance(rec[k], str):
                rec[k] = json.dumps(rec[k])
        cols = ",".join(rec)
        with self._lock:
            self.db.execute(f"INSERT INTO sandboxes ({cols}) VALUES ({','.join('?' * len(rec))})", list(rec.values()))
        self.event(rec["id"], "created", rec.get("parent_id") or "")
        return self.get_sandbox(rec["id"])

    def get_sandbox(self, sid: str) -> dict:
        rows = self._rows("SELECT * FROM sandboxes WHERE id = ?", (sid,))
        if not rows:
            raise NotFound(f"sandbox {sid} not found")
        r = rows[0]
        for k in JSON_COLS:
            r[k] = json.loads(r[k] or "null")
        return r

    def list_sandboxes(self, include_destroyed=False) -> list[dict]:
        sql = "SELECT id FROM sandboxes" + ("" if include_destroyed else " WHERE state != 'DESTROYED'") + " ORDER BY created_at"
        return [self.get_sandbox(r["id"]) for r in self._rows(sql)]

    def update_fields(self, sid: str, **fields) -> None:
        for k, v in list(fields.items()):
            if isinstance(v, (dict, list)):
                fields[k] = json.dumps(v)
        fields["updated_at"] = time.time()
        sets = ",".join(f"{k} = ?" for k in fields)
        with self._lock:
            self.db.execute(f"UPDATE sandboxes SET {sets} WHERE id = ?", [*fields.values(), sid])

    def transition(self, sid: str, new_state: str, expect_version: int | None = None, detail: str = "") -> dict:
        """Move a sandbox to new_state if the edge is legal and the version matches."""
        with self.tx() as db:
            row = db.execute("SELECT state, version FROM sandboxes WHERE id = ?", (sid,)).fetchone()
            if row is None:
                raise NotFound(f"sandbox {sid} not found")
            cur, ver = row["state"], row["version"]
            if expect_version is not None and expect_version != ver:
                raise VersionConflict(f"sandbox {sid} version {ver} != expected {expect_version}")
            if new_state == cur:
                return self.get_sandbox(sid)
            if new_state not in TRANSITIONS[cur]:
                raise InvalidTransition(f"illegal transition {cur} -> {new_state} for {sid}")
            n = db.execute(
                "UPDATE sandboxes SET state = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?",
                (new_state, time.time(), sid, ver),
            ).rowcount
            if n != 1:
                raise VersionConflict(f"sandbox {sid} changed concurrently")
            db.execute("INSERT INTO events (ts, sandbox_id, kind, detail) VALUES (?,?,?,?)",
                       (time.time(), sid, f"state:{cur}->{new_state}", detail))
        return self.get_sandbox(sid)

    def bump_deny(self, sid: str) -> int:
        with self._lock:
            self.db.execute("UPDATE sandboxes SET deny_count = deny_count + 1 WHERE id = ?", (sid,))
            return self.db.execute("SELECT deny_count FROM sandboxes WHERE id = ?", (sid,)).fetchone()[0]

    # ---- snapshots -----------------------------------------------------
    def insert_snapshot(self, sid, layers, manifest, kind, parent=None, label=None) -> dict:
        snap_id = new_id("snap")
        with self._lock:
            self.db.execute(
                "INSERT INTO snapshots (id, sandbox_id, parent_snapshot, layers, manifest, kind, label, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (snap_id, sid, parent, json.dumps(layers), json.dumps(manifest, sort_keys=True), kind, label, time.time()),
            )
        self.event(sid, "snapshot", f"{snap_id} ({kind})")
        return self.get_snapshot(snap_id)

    def get_snapshot(self, snap_id: str) -> dict:
        rows = self._rows("SELECT * FROM snapshots WHERE id = ?", (snap_id,))
        if not rows:
            raise NotFound(f"snapshot {snap_id} not found")
        r = rows[0]
        r["layers"] = json.loads(r["layers"])
        r["manifest"] = json.loads(r["manifest"])
        return r

    def list_snapshots(self, sid: str) -> list[dict]:
        out = []
        for r in self._rows("SELECT id FROM snapshots WHERE sandbox_id = ? ORDER BY created_at", (sid,)):
            s = self.get_snapshot(r["id"])
            s["files"] = len(s.pop("manifest"))
            out.append(s)
        return out

    def latest_snapshot(self, sid: str) -> str | None:
        rows = self._rows("SELECT id FROM snapshots WHERE sandbox_id = ? ORDER BY created_at DESC LIMIT 1", (sid,))
        return rows[0]["id"] if rows else None

    # ---- alerts, logs, events -----------------------------------------
    def add_alert(self, sid, kind, severity, detail: dict) -> dict:
        aid = new_id("al")
        with self._lock:
            self.db.execute("INSERT INTO alerts (id, sandbox_id, kind, severity, detail, created_at) VALUES (?,?,?,?,?,?)",
                            (aid, sid, kind, severity, json.dumps(detail), time.time()))
        self.event(sid, "alert", kind)
        return {"id": aid, "sandbox_id": sid, "kind": kind, "severity": severity, "detail": detail}

    def alerts(self, sid: str) -> list[dict]:
        rows = self._rows("SELECT * FROM alerts WHERE sandbox_id = ? ORDER BY created_at", (sid,))
        for r in rows:
            r["detail"] = json.loads(r["detail"])
        return rows

    def log_egress(self, sid, method, host, path, decision, reason="", injected=None, canary_hit=None):
        with self._lock:
            self.db.execute(
                "INSERT INTO egress_log (ts, sandbox_id, method, host, path, decision, reason, injected, canary_hit) VALUES (?,?,?,?,?,?,?,?,?)",
                (time.time(), sid, method, host, path, decision, reason, injected, canary_hit),
            )

    def egress(self, sid: str) -> list[dict]:
        return self._rows("SELECT * FROM egress_log WHERE sandbox_id = ? ORDER BY id", (sid,))

    def event(self, sid, kind, detail=""):
        with self._lock:
            self.db.execute("INSERT INTO events (ts, sandbox_id, kind, detail) VALUES (?,?,?,?)", (time.time(), sid, kind, detail))

    def events(self, sid: str) -> list[dict]:
        return self._rows("SELECT * FROM events WHERE sandbox_id = ? ORDER BY id", (sid,))

    # ---- idempotency ---------------------------------------------------
    def idem_begin(self, scope: str, key: str | None):
        """Returns (owner, stored_response). owner=True means the caller does the work."""
        if not key:
            return True, None
        with self._lock:
            try:
                self.db.execute("INSERT INTO idempotency (scope, key, response, created_at) VALUES (?,?,NULL,?)", (scope, key, time.time()))
                return True, None
            except sqlite3.IntegrityError:
                pass
        deadline = time.time() + 60
        while time.time() < deadline:
            row = self._rows("SELECT response FROM idempotency WHERE scope = ? AND key = ?", (scope, key))
            if not row:  # owner failed and released the key
                return self.idem_begin(scope, key)
            if row[0]["response"] is not None:
                return False, json.loads(row[0]["response"])
            time.sleep(0.02)
        raise VersionConflict("idempotent request still in progress")

    def idem_finish(self, scope: str, key: str | None, response) -> None:
        if key:
            with self._lock:
                self.db.execute("UPDATE idempotency SET response = ? WHERE scope = ? AND key = ?", (json.dumps(response), scope, key))

    def idem_abort(self, scope: str, key: str | None) -> None:
        if key:
            with self._lock:
                self.db.execute("DELETE FROM idempotency WHERE scope = ? AND key = ? AND response IS NULL", (scope, key))

    # ---- upstream host mapping (local mocks, internal mirrors) ----------
    def set_upstream(self, host: str, target: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO upstreams (host, target) VALUES (?,?)", (host.lower(), target))

    def upstreams(self) -> dict:
        return {r["host"]: r["target"] for r in self._rows("SELECT host, target FROM upstreams")}
