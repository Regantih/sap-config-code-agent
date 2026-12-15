"""SQLite WAL execution journal for runs, commands, checkpoints, verifications, and code gates."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .envelope import utcnow_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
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
CREATE TABLE IF NOT EXISTS commands (
  command_id TEXT PRIMARY KEY,
  run_id TEXT,
  op TEXT NOT NULL,
  args TEXT NOT NULL,
  mutating INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  result TEXT
);
CREATE TABLE IF NOT EXISTS checkpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  label TEXT NOT NULL,
  note TEXT,
  state TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS failures (
  run_id TEXT NOT NULL,
  step_key TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (run_id, step_key)
);
CREATE TABLE IF NOT EXISTS verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  label TEXT NOT NULL,
  passed INTEGER NOT NULL,
  details TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS code_gates (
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


class Journal:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.db.execute("PRAGMA journal_mode=WAL;")
        self.db.execute("PRAGMA busy_timeout=5000;")
        self.db.execute("PRAGMA foreign_keys=ON;")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def _exec(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(sql, params)

    # -- runs -----------------------------------------------------------
    def create_run(self, run_id: str, package_id: str, sha: str, sid: str, client: str) -> None:
        self._exec(
            "INSERT INTO runs (run_id, package_id, package_sha, sid, client, status, started_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (run_id, package_id, sha, sid, client, "active", utcnow_iso()),
        )

    def run(self, run_id: str) -> dict[str, Any] | None:
        row = self._exec("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        return dict(row) if row else None

    def active_run(self) -> dict[str, Any] | None:
        row = self._exec(
            "SELECT * FROM runs WHERE status IN ('active','halted') ORDER BY started_at DESC"
        ).fetchone()
        return dict(row) if row else None

    def list_runs(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._exec("SELECT * FROM runs ORDER BY started_at DESC")]

    def update_run(self, run_id: str, **fields: Any) -> None:
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE runs SET {cols} WHERE run_id=?", (*fields.values(), run_id))

    def bump_run(self, run_id: str, column: str) -> int:
        if column not in ("saves", "commands"):
            raise ValueError(f"Unsupported bump column: {column}")
        self._exec(f"UPDATE runs SET {column}={column}+1 WHERE run_id=?", (run_id,))
        row = self.run(run_id)
        return int(row[column]) if row else 0

    # -- commands -------------------------------------------------------
    def add_command(
        self, command_id: str, run_id: str | None, op: str, args: dict[str, Any], mutating: bool
    ) -> None:
        self._exec(
            "INSERT INTO commands VALUES (?,?,?,?,?,?,?,?,?)",
            (command_id, run_id, op, json.dumps(args), int(mutating), "sent", utcnow_iso(), None, None),
        )

    def finish_command(self, command_id: str, status: str, result: dict[str, Any] | None) -> None:
        self._exec(
            "UPDATE commands SET status=?, finished_at=?, result=? WHERE command_id=?",
            (status, utcnow_iso(), json.dumps(result) if result is not None else None, command_id),
        )

    def unresolved_commands(self) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._exec(
                "SELECT * FROM commands WHERE status IN ('sent','unknown') ORDER BY created_at"
            )
        ]

    # -- checkpoints / failures / verifications -------------------------
    def add_checkpoint(self, run_id: str, label: str, note: str, state: dict[str, Any]) -> int:
        cur = self._exec(
            "INSERT INTO checkpoints (run_id, label, note, state, created_at) VALUES (?,?,?,?,?)",
            (run_id, label, note, json.dumps(state), utcnow_iso()),
        )
        return int(cur.lastrowid or 0)

    def checkpoints(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._exec("SELECT * FROM checkpoints WHERE run_id=? ORDER BY id", (run_id,))
        return [{**dict(r), "state": json.loads(r["state"] or "{}")} for r in rows]

    def record_failure(self, run_id: str, step_key: str) -> int:
        self._exec(
            "INSERT INTO failures VALUES (?,?,1) ON CONFLICT(run_id, step_key) "
            "DO UPDATE SET count=count+1",
            (run_id, step_key),
        )
        row = self._exec(
            "SELECT count FROM failures WHERE run_id=? AND step_key=?", (run_id, step_key)
        ).fetchone()
        return int(row[0]) if row else 1

    def add_verification(
        self, run_id: str | None, label: str, passed: bool, details: dict[str, Any]
    ) -> None:
        self._exec(
            "INSERT INTO verifications (run_id, label, passed, details, created_at) VALUES (?,?,?,?,?)",
            (run_id, label, int(passed), json.dumps(details), utcnow_iso()),
        )

    def verifications(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._exec("SELECT * FROM verifications WHERE run_id=? ORDER BY id", (run_id,))
        return [{**dict(r), "details": json.loads(r["details"])} for r in rows]

    # -- code quality gates ---------------------------------------------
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
        self._exec(
            "INSERT INTO code_gates "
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
        row = self._exec(
            "SELECT * FROM code_gates WHERE run_id=? AND object_key=?", (run_id, object_key)
        ).fetchone()
        return dict(row) if row else None

    def code_gates(self, run_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._exec("SELECT * FROM code_gates WHERE run_id=? ORDER BY object_key", (run_id,))
        ]
