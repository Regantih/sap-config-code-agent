"""In-memory mock SAP S/4HANA ConfigBackend (SM30/OBB8, OData CBO, BC Sets, popups, recovery)."""

from __future__ import annotations

from copy import deepcopy
from typing import Any


class MockConfigBackend:
    """Deterministic SAP sandbox config simulator for zero-SAP testing and demos."""

    def __init__(
        self,
        sid: str = "S4S",
        client: str = "100",
        sandboxes: list[tuple[str, str]] | None = None,
    ):
        self.sid = sid.upper()
        self.client = str(client).zfill(3)
        self.available_sandboxes: list[tuple[str, str]] = (
            [(s.upper(), str(c).zfill(3)) for s, c in sandboxes] if sandboxes else [(self.sid, self.client)]
        )
        self.current_tcode = "SESSION_MANAGER"
        self.selected = False
        self.pending_transport_popup = False
        self.dirty_draft: dict[str, Any] = {}
        self.last_statusbar: dict[str, str] = {"type": "S", "id": "00", "number": "000", "text": "Ready"}
        self.popups: list[dict[str, Any]] = []
        self.ledger: dict[str, dict[str, Any]] = {}
        # Simulated customizing tables / views (e.g., OBB8 / V_T052, OData CBO)
        self.tables: dict[str, dict[str, dict[str, Any]]] = {
            "OBB8": {
                "Z001": {
                    "V_T052-ZTERM": "Z001",
                    "V_T052-TEXT1": "Immediate net",
                    "V_T052-ZTAG1": "0",
                    "V_T052-KOART_D": True,
                    "V_T052-KOART_K": True,
                }
            },
            "odata:YY1_PAYMENT_RULE": {},
            "bcset:ZBC_DEMO": {},
        }
        self.modifiable_transports: set[str] = {f"{self.sid}K900101", f"{self.sid}K900102"}
        self.assigned_transports: list[dict[str, Any]] = []
        self.inject_post_action_tcode: str | None = None

    def health(self) -> dict[str, Any]:
        return {"backend": "mock_config", "online": True, "sid": self.sid, "client": self.client}

    def list_sessions(self) -> list[dict[str, Any]]:
        return [
            {
                "connection": idx,
                "session": 0,
                "sid": s,
                "client": c,
                "title": f"SAP S/4HANA Sandbox {s}/{c}",
                "transaction": self.current_tcode,
            }
            for idx, (s, c) in enumerate(self.available_sandboxes)
        ]

    def select_session(self, sid: str, client: str) -> dict[str, Any]:
        pair = (sid.upper(), str(client).zfill(3))
        if pair not in self.available_sandboxes:
            raise ValueError(f"Mock session {pair[0]}/{pair[1]} not in configured sandboxes")
        self.sid, self.client = pair
        self.selected = True
        return next(s for s in self.list_sessions() if s["sid"] == self.sid and s["client"] == self.client)

    def read_screen(self, window: str = "wnd[0]") -> dict[str, Any]:
        entries = self.tables.get(self.current_tcode, {})
        fields = dict(self.dirty_draft)
        return {
            "window": window,
            "info": {
                "sid": self.sid,
                "client": self.client,
                "transaction": self.current_tcode,
                "title": f"{self.current_tcode} ({self.sid}/{self.client})",
            },
            "statusbar": dict(self.last_statusbar),
            "popups": deepcopy(self.popups),
            "fields": fields,
            "entries": deepcopy(entries),
        }

    def start_transaction(self, tcode: str, *, allow_leave: bool) -> dict[str, Any]:
        if self.popups:
            return {
                "status": "error",
                "error": {"code": "MODAL_OPEN", "message": "Resolve open dialog before leaving transaction."},
                "state": self.read_screen(),
            }
        if self.dirty_draft and not allow_leave:
            return {
                "status": "error",
                "error": {"code": "WOULD_LEAVE_UNSAVED", "message": "Unsaved edits exist on screen."},
                "state": self.read_screen(),
            }
        self.dirty_draft.clear()
        self.current_tcode = tcode.upper()
        self.last_statusbar = {"type": "S", "id": "00", "number": "000", "text": f"Opened {self.current_tcode}"}
        return {"status": "ok", "state": self.read_screen()}

    def execute_batch(self, steps: list[dict[str, Any]], *, allow_save: bool) -> dict[str, Any]:
        executed: list[dict[str, Any]] = []
        saved = False
        for idx, step in enumerate(steps):
            op = step["action"]
            if op == "set_text":
                field = step["field"].upper()
                val = str(step["value"])
                if field == "FAIL_ME":
                    executed.append({"step": idx, "action": op, "status": "error", "error": "Simulated field error"})
                    return {
                        "status": "error",
                        "error": {"code": "STEP_FAILED", "message": f"Step {idx} failed on {field}"},
                        "steps": executed,
                        "state": self.read_screen(),
                    }
                prev = self.dirty_draft.get(field, "")
                self.dirty_draft[field] = val
                executed.append({"step": idx, "action": op, "field": field, "previous": prev, "new": val, "status": "ok"})
            elif op == "set_checkbox":
                field = step["field"].upper()
                sel = bool(step["selected"])
                prev = self.dirty_draft.get(field, False)
                self.dirty_draft[field] = sel
                executed.append({"step": idx, "action": op, "field": field, "previous": prev, "new": sel, "status": "ok"})
            elif op == "set_combo":
                field = step["field"].upper()
                key = str(step["key"])
                prev = self.dirty_draft.get(field, "")
                self.dirty_draft[field] = key
                executed.append({"step": idx, "action": op, "field": field, "previous": prev, "new": key, "status": "ok"})
            elif op == "press":
                label = str(step.get("label", ""))
                if "save" in label.lower() or step.get("is_save"):
                    if not allow_save:
                        executed.append({"step": idx, "action": op, "status": "blocked"})
                        return {
                            "status": "blocked",
                            "error": {"code": "SAVE_NOT_ALLOWED", "message": "Save not permitted"},
                            "steps": executed,
                            "state": self.read_screen(),
                        }
                    self._commit_draft()
                    saved = True
                executed.append({"step": idx, "action": op, "label": label, "status": "ok", "saved": saved})
            elif op == "key":
                key_name = str(step.get("key", "")).lower()
                if key_name == "save":
                    if not allow_save:
                        executed.append({"step": idx, "action": op, "status": "blocked"})
                        return {
                            "status": "blocked",
                            "error": {"code": "SAVE_NOT_ALLOWED", "message": "Save key not permitted"},
                            "steps": executed,
                            "state": self.read_screen(),
                        }
                    self._commit_draft()
                    saved = True
                if self.inject_post_action_tcode:
                    self.current_tcode = self.inject_post_action_tcode
                    self.inject_post_action_tcode = None
                executed.append({"step": idx, "action": op, "key": key_name, "status": "ok", "saved": saved})
            else:
                executed.append({"step": idx, "action": op, "status": "ok"})
        return {"status": "ok", "steps": executed, "saved": saved, "state": self.read_screen()}

    def _commit_draft(self) -> None:
        bucket = self.tables.setdefault(self.current_tcode, {})
        key = (
            self.dirty_draft.get("V_T052-ZTERM")
            or self.dirty_draft.get("KEY")
            or next((str(v) for v in self.dirty_draft.values() if isinstance(v, str)), "NEW")
        )
        bucket[key] = deepcopy(self.dirty_draft)
        self.dirty_draft.clear()
        self.pending_transport_popup = True
        self.popups = [{"id": "wnd[1]", "title": "Prompt for Customizing request", "texts": ["Request"]}]
        self.last_statusbar = {"type": "S", "id": "SV", "number": "018", "text": "Data was saved"}

    def apply_api_config(
        self, api_target: str, key: str, fields: dict[str, str], checkboxes: dict[str, bool]
    ) -> dict[str, Any]:
        bucket = self.tables.setdefault(api_target, {})
        prev = deepcopy(bucket.get(key))
        merged: dict[str, Any] = dict(prev or {})
        merged.update(fields)
        merged.update(checkboxes)
        bucket[key] = merged
        self.pending_transport_popup = False
        self.last_statusbar = {"type": "S", "id": "API", "number": "001", "text": f"Updated {api_target}/{key}"}
        return {"status": "ok", "api_target": api_target, "key": key, "previous": prev, "new": merged}

    def read_api_config(self, api_target: str, key: str) -> dict[str, Any]:
        entry = self.tables.get(api_target, {}).get(key)
        return {"status": "ok", "api_target": api_target, "key": key, "found": entry is not None, "entry": deepcopy(entry)}

    def assign_transport(self, request: str) -> dict[str, Any]:
        if request not in self.modifiable_transports:
            self.last_statusbar = {
                "type": "E",
                "id": "TK",
                "number": "102",
                "text": f"Request {request} is already released or not modifiable",
            }
            return {
                "status": "error",
                "error": {"code": "TRANSPORT_NOT_MODIFIABLE", "message": self.last_statusbar["text"]},
                "state": self.read_screen(),
            }
        self.pending_transport_popup = False
        self.popups = []
        self.assigned_transports.append({"request": request, "tcode": self.current_tcode})
        self.last_statusbar = {"type": "S", "id": "TK", "number": "001", "text": f"Assigned to {request}"}
        return {"status": "ok", "request": request, "state": self.read_screen()}

    def command_ledger_status(self, command_id: str) -> dict[str, Any]:
        return deepcopy(self.ledger.get(command_id, {"state": "never_seen"}))
