"""SQLite WAL execution journal for runs, dispatches, milestones, verifications, and ABAP gates."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .envelope import utcnow_iso

JOURNAL_DDL = """
CREATE TABLE IF NOT EXISTS execution_runs (
  run_id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL,
  package_sha TEXT NOT NULL,
  sid TEXT NOT NULL,
  client TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  halted_reason TEXT,
  saves INTEGER NOT NULL DEFAULT 0,
  commands INTEGER NOT NULL DEFAULT 0,
  dirty INTEGER NOT NULL DEFAULT 0,
  summary TEXT
);
CREATE TABLE IF NOT EXISTS dispatch_log (
  command_id TEXT PRIMARY KEY,
  run_id TEXT,
  op TEXT NOT NULL,
  args_json TEXT NOT NULL,
  mutating INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  result_json TEXT
);
CREATE TABLE IF NOT EXISTS run_milestones (
  milestone_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  label TEXT NOT NULL,
  note TEXT,
  state_json TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS step_error_counts (
  run_id TEXT NOT NULL,
  step_key TEXT NOT NULL,
  error_count INTEGER NOT NULL,
  PRIMARY KEY (run_id, step_key)
);
CREATE TABLE IF NOT EXISTS verification_results (
  verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  label TEXT NOT NULL,
  passed INTEGER NOT NULL,
  details_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS abap_gate_state (
  run_id TEXT NOT NULL,
  object_key TEXT NOT NULL,
  diff_reviewed INTEGER NOT NULL DEFAULT 0,
  syntax_passed INTEGER NOT NULL DEFAULT 0,
  atc_passed INTEGER NOT NULL DEFAULT 0,
  unit_passed INTEGER NOT NULL DEFAULT 0,
  activated INTEGER NOT NULL DEFAULT 0,
  source_hash TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (run_id, object_key)
);
"""

_ALLOWED_RUN_PATCH_COLUMNS = frozenset({"status", "ended_at", "halted_reason", "dirty", "summary"})


class Journal:
    """Thread-safe SQLite WAL state store for sandbox execution lifecycles."""

    def __init__(self, db_path: Path):
        resolved = Path(db_path)
        os.makedirs(resolved.parent, exist_ok=True)
        self._conn = sqlite3.connect(
            database=str(resolved),
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._mu = threading.Lock()
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        with self._conn:
            self._conn.executescript(JOURNAL_DDL)

    def close(self) -> None:
        self._conn.close()

    def _run_sql(self, statement: str, args: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._mu:
            with self._conn:
                return self._conn.execute(statement, args)

    def open_run(
        self,
        *,
        run_id: str,
        package_id: str,
        package_sha: str,
        sid: str,
        client: str,
    ) -> None:
        self._run_sql(
            "INSERT INTO execution_runs "
            "(run_id, package_id, package_sha, sid, client, status, started_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (run_id, package_id, package_sha, sid, client, "active", utcnow_iso()),
        )

    def run(self, run_id: str) -> dict[str, Any] | None:
        row = self._run_sql(
            "SELECT * FROM execution_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        return dict(row) if row else None

    def active_run(self) -> dict[str, Any] | None:
        row = self._run_sql(
            "SELECT * FROM execution_runs WHERE status IN ('active','halted') "
            "ORDER BY started_at DESC"
        ).fetchone()
        return dict(row) if row else None

    def list_runs(self) -> list[dict[str, Any]]:
        rows = self._run_sql("SELECT * FROM execution_runs ORDER BY started_at DESC")
        return [dict(r) for r in rows]

    def patch_run(self, run_id: str, **updates: Any) -> None:
        invalid = set(updates) - _ALLOWED_RUN_PATCH_COLUMNS
        if invalid:
            raise ValueError(f"Disallowed run columns: {sorted(invalid)}")
        assignments = ", ".join(f"{col} = ?" for col in updates)
        params = (*updates.values(), run_id)
        self._run_sql(f"UPDATE execution_runs SET {assignments} WHERE run_id = ?", params)

    def increment_counter(self, run_id: str, metric: str) -> int:
        if metric not in ("saves", "commands"):
            raise ValueError(f"Unsupported run metric: {metric}")
        self._run_sql(
            f"UPDATE execution_runs SET {metric} = {metric} + 1 WHERE run_id = ?",
            (run_id,),
        )
        row = self.run(run_id)
        return int(row[metric]) if row else 0

    def log_dispatch(
        self,
        command_id: str,
        run_id: str | None,
        op: str,
        args: dict[str, Any],
        mutating: bool,
    ) -> None:
        self._run_sql(
            "INSERT INTO dispatch_log "
            "(command_id, run_id, op, args_json, mutating, status, created_at, finished_at, result_json) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (command_id, run_id, op, json.dumps(args), int(mutating), "sent", utcnow_iso(), None, None),
        )

    def complete_dispatch(
        self,
        command_id: str,
        outcome: str,
        payload: dict[str, Any] | None = None,
    ) -> None:
        encoded = json.dumps(payload) if payload is not None else None
        self._run_sql(
            "UPDATE dispatch_log SET status = ?, finished_at = ?, result_json = ? WHERE command_id = ?",
            (outcome, utcnow_iso(), encoded, command_id),
        )

    def unresolved_commands(self) -> list[dict[str, Any]]:
        rows = self._run_sql(
            "SELECT * FROM dispatch_log WHERE status IN ('sent','unknown') ORDER BY created_at"
        )
        return [dict(r) for r in rows]

    def add_checkpoint(self, run_id: str, label: str, note: str, state: dict[str, Any]) -> int:
        cur = self._run_sql(
            "INSERT INTO run_milestones (run_id, label, note, state_json, created_at) "
            "VALUES (?,?,?,?,?)",
            (run_id, label, note, json.dumps(state), utcnow_iso()),
        )
        return int(cur.lastrowid or 0)

    def checkpoints(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._run_sql(
            "SELECT * FROM run_milestones WHERE run_id = ? ORDER BY milestone_id",
            (run_id,),
        )
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["state"] = json.loads(item.pop("state_json") or "{}")
            out.append(item)
        return out

    def increment_step_error(self, run_id: str, step_key: str) -> int:
        self._run_sql(
            "INSERT INTO step_error_counts (run_id, step_key, error_count) VALUES (?,?,1) "
            "ON CONFLICT(run_id, step_key) DO UPDATE SET error_count = error_count + 1",
            (run_id, step_key),
        )
        row = self._run_sql(
            "SELECT error_count FROM step_error_counts WHERE run_id = ? AND step_key = ?",
            (run_id, step_key),
        ).fetchone()
        return int(row[0]) if row else 1

    def save_verification(
        self,
        *,
        run_id: str | None,
        label: str,
        passed: bool,
        details: dict[str, Any],
    ) -> None:
        self._run_sql(
            "INSERT INTO verification_results (run_id, label, passed, details_json, created_at) "
            "VALUES (?,?,?,?,?)",
            (run_id, label, int(passed), json.dumps(details), utcnow_iso()),
        )

    def verifications(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._run_sql(
            "SELECT * FROM verification_results WHERE run_id = ? ORDER BY verification_id",
            (run_id,),
        )
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            out.append(item)
        return out

    def set_code_gate(
        self,
        run_id: str,
        object_key: str,
        *,
        source_hash: str | None = None,
        diff_reviewed: bool | None = None,
        syntax_passed: bool | None = None,
        atc_passed: bool | None = None,
        unit_passed: bool | None = None,
        activated: bool | None = None,
        reset_checks: bool = False,
    ) -> dict[str, Any]:
        existing = self.get_code_gate(run_id, object_key) or {
            "diff_reviewed": 0,
            "syntax_passed": 0,
            "atc_passed": 0,
            "unit_passed": 0,
            "activated": 0,
            "source_hash": None,
        }
        if reset_checks:
            existing.update(syntax_passed=0, atc_passed=0, unit_passed=0, activated=0)
        if source_hash is not None:
            existing["source_hash"] = source_hash
        for key, val in (
            ("diff_reviewed", diff_reviewed),
            ("syntax_passed", syntax_passed),
            ("atc_passed", atc_passed),
            ("unit_passed", unit_passed),
            ("activated", activated),
        ):
            if val is not None:
                existing[key] = int(val)
        now = utcnow_iso()
        self._run_sql(
            "INSERT INTO abap_gate_state "
            "(run_id, object_key, diff_reviewed, syntax_passed, atc_passed, unit_passed, activated, source_hash, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(run_id, object_key) DO UPDATE SET "
            "diff_reviewed=excluded.diff_reviewed, syntax_passed=excluded.syntax_passed, "
            "atc_passed=excluded.atc_passed, unit_passed=excluded.unit_passed, "
            "activated=excluded.activated, source_hash=excluded.source_hash, updated_at=excluded.updated_at",
            (
                run_id,
                object_key,
                existing["diff_reviewed"],
                existing["syntax_passed"],
                existing["atc_passed"],
                existing["unit_passed"],
                existing["activated"],
                existing["source_hash"],
                now,
            ),
        )
        return self.get_code_gate(run_id, object_key) or {}

    def get_code_gate(self, run_id: str, object_key: str) -> dict[str, Any] | None:
        row = self._run_sql(
            "SELECT * FROM abap_gate_state WHERE run_id = ? AND object_key = ?",
            (run_id, object_key),
        ).fetchone()
        return dict(row) if row else None

    def code_gates(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._run_sql(
            "SELECT * FROM abap_gate_state WHERE run_id = ? ORDER BY object_key",
            (run_id,),
        )
        return [dict(r) for r in rows]
