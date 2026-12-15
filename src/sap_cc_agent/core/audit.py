"""Cross-process file-locked, HMAC-authenticated hash-chained JSONL audit log."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from .envelope import derive_subkey, utcnow_iso

GENESIS_HASH = "0" * 64


class AuditLog:
    """Append-only audit chain where every entry is linked by prev_mac and authenticated by HMAC."""

    def __init__(self, log_path: Path, signing_key: bytes):
        self.path = Path(log_path)
        os.makedirs(self.path.parent, exist_ok=True)
        self.lock_path = self.path.with_suffix(".lock")
        self._audit_key = derive_subkey(signing_key, "audit")

    def _compute_mac(self, entry_without_mac: dict[str, Any]) -> str:
        body = json.dumps(entry_without_mac, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hmac.new(self._audit_key, body, hashlib.sha256).hexdigest()

    def _read_last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS_HASH
        rec = json.loads(last_line)
        return int(rec["seq"]), str(rec["mac"])

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self.lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            seq, prev_mac = self._read_last()
            entry: dict[str, Any] = {
                "seq": seq + 1,
                "ts": utcnow_iso(),
                "event": event,
                "prev_mac": prev_mac,
                **data,
            }
            entry["mac"] = self._compute_mac(entry)
            serialized = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            with self.path.open(mode="a", encoding="utf-8") as writer:
                writer.write(f"{serialized}\n")
                writer.flush()
            return entry

    def entries(self, run_id: str | None = None) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                if run_id is None or rec.get("run_id") == run_id:
                    out.append(rec)
        return out

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS_HASH
        expected_seq = 1
        for rec in self.entries():
            if rec.get("seq") != expected_seq:
                return False, f"Sequence gap at seq {rec.get('seq')} (expected {expected_seq})"
            if rec.get("prev_mac") != prev:
                return False, f"Chain broken at seq {rec.get('seq')}"
            claimed = str(rec.get("mac", ""))
            body = {k: v for k, v in rec.items() if k != "mac"}
            expected = self._compute_mac(body)
            if not hmac.compare_digest(expected, claimed):
                return False, f"HMAC verification failed at seq {rec.get('seq')}"
            prev = claimed
            expected_seq += 1
        return True, f"Audit chain intact ({expected_seq - 1} entries verified)"
