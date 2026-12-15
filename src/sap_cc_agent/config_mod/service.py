"""Configuration execution service with strict policy, value-binding, dirty-tracking & recovery."""

from __future__ import annotations

import re
import uuid
from typing import Any

from ..core.audit import AuditLog
from ..core.journal import Journal
from ..core.packages import ChangePackage
from ..core.policy import Policy, PolicyViolation, resolve_virtual_key
from ..core.sanitize import sanitize_value, wrap_untrusted
from .backend import ConfigBackend

DIAGNOSIS_RULES = (
    (r"data (was|were|has been) saved|daten wurden gesichert", "saved", "success"),
    (r"already exists|bereits vorhanden", "duplicate_key", "decide"),
    (r"not authori[sz]ed|no authori[sz]ation|keine berechtigung", "authorization", "stop"),
    (r"locked by|gesperrt durch", "lock", "retry_later"),
    (r"released|not modifiable|freigegeben", "transport", "stop"),
    (r"cross-client|client-independent|mandantenübergreifend", "cross_client", "stop"),
    (r"runtime error|laufzeitfehler|short dump", "dump", "stop"),
    (r"data will be lost|daten gehen verloren", "data_loss", "stop"),
)


class ConfigService:
    def __init__(self, policy: Policy, journal: Journal, audit: AuditLog, backend: ConfigBackend):
        self.policy = policy
        self.journal = journal
        self.audit = audit
        self.backend = backend

    def list_sessions(self) -> dict[str, Any]:
        sessions = self.backend.list_sessions()
        annotated = []
        for s in sessions:
            item = dict(s)
            try:
                self.policy.check_sandbox(s["sid"], s["client"], title=s.get("title", ""))
                item["policy"] = "approved_sandbox"
            except PolicyViolation as exc:
                item["policy"] = f"refused:{exc.code}"
            annotated.append(item)
        return {"status": "ok", "sessions": wrap_untrusted(annotated, provenance="sap_config_sessions")}

    def read_screen(self, window: str = "wnd[0]") -> dict[str, Any]:
        raw = self.backend.read_screen(window)
        self.audit.append("config_read", window=window, tcode=raw.get("info", {}).get("transaction"))
        return {"status": "ok", "screen": wrap_untrusted(raw, provenance=f"sap_screen:{window}")}

    def start_transaction(self, tcode: str, run: dict[str, Any] | None, pkg: ChangePackage | None) -> dict[str, Any]:
        self.policy.require_mode("plan")
        clean = self.policy.check_transaction(tcode, pkg.transactions if pkg else None)
        allow_leave = not bool(run and run["dirty"])
        res = self.backend.start_transaction(clean, allow_leave=allow_leave)
        self.audit.append(
            "config_action",
            run_id=run["run_id"] if run else None,
            action="start_transaction",
            target=clean,
            status=res["status"],
        )
        self._post_check(res.get("state", {}), run)
        return {"status": res["status"], "error": res.get("error"), "screen": wrap_untrusted(res.get("state", {}), provenance="sap_screen:wnd[0]")}

    def apply_batch(
        self,
        steps: list[dict[str, Any]],
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
        *,
        change_id: str | None = None,
    ) -> dict[str, Any]:
        self.policy.require_mode("plan")
        if not steps or len(steps) > 40:
            raise PolicyViolation("BAD_BATCH", "Batch must contain 1..40 steps.")
        if run and run["status"] == "halted":
            raise PolicyViolation("RUN_HALTED", f"Run {run['run_id']} is halted: {run['halted_reason']}.")

        save_allowed = bool(
            run and pkg and run["status"] == "active" and run["saves"] < pkg.max_saves and self.policy.mode_allows("change")
        )
        current_state = self.backend.read_screen()
        current_tcode = str(current_state.get("info", {}).get("transaction", ""))

        saving_step = False
        for idx, st in enumerate(steps):
            action = str(st.get("action", "")).lower()
            is_last = idx == len(steps) - 1
            if action == "set_text":
                field = str(st.get("field", ""))
                if field.lower().endswith("okcd"):
                    raise PolicyViolation("OKCODE_BLOCKED", "Never type into okcd; use sap_cfg_start_transaction.", halt=True)
                if pkg is not None:
                    pkg.check_field_value(field, str(st.get("value", "")), change_id=change_id)
            elif action == "set_combo":
                field = str(st.get("field", ""))
                if pkg is not None:
                    pkg.check_field_value(field, str(st.get("key", "")), change_id=change_id)
            elif action == "set_checkbox":
                field = str(st.get("field", ""))
                if pkg is not None:
                    pkg.check_checkbox_value(field, bool(st.get("selected")), change_id=change_id)
            elif action == "press":
                cls = self.policy.check_button_or_fcode(
                    label=str(st.get("label", "")),
                    fcode=str(st.get("fcode", "")),
                    allow_save=save_allowed and is_last,
                )
                if cls == "save" or st.get("is_save"):
                    if not (save_allowed and is_last):
                        raise PolicyViolation("SAVE_NOT_ALLOWED", "Save is allowed only as the last step of an approved run.")
                    saving_step = True
            elif action == "key":
                key_name = str(st.get("key", "")).lower()
                if resolve_virtual_key(key_name) is None:
                    raise PolicyViolation("UNKNOWN_KEY", f"Unsupported key '{key_name}'.")
                if key_name == "execute":
                    self.policy.check_execute_allowed(current_tcode, pkg.transactions if pkg else None)
                if key_name == "save":
                    if not (save_allowed and is_last):
                        raise PolicyViolation("SAVE_NOT_ALLOWED", "Save key is allowed only as the last step of an approved run.")
                    saving_step = True
            else:
                raise PolicyViolation("UNKNOWN_ACTION", f"Unsupported batch step action '{action}'.")

        if saving_step and pkg is not None:
            for df, dv in (current_state.get("fields") or {}).items():
                if isinstance(dv, bool):
                    pkg.check_checkbox_value(str(df), dv, change_id=change_id)
                else:
                    pkg.check_field_value(str(df), str(dv), change_id=change_id)

        cmd_id = uuid.uuid4().hex
        self.journal.log_dispatch(cmd_id, run["run_id"] if run else None, "config.batch", {"steps": steps}, mutating=True)
        res = self.backend.execute_batch(steps, allow_save=saving_step and save_allowed)
        self.journal.complete_dispatch(cmd_id, res["status"], res)

        # Mark dirty whenever ANY mutating step succeeded, even if a later step failed.
        done_steps = res.get("steps", [])
        any_mutated = any(
            s.get("status") == "ok" and s.get("action") in ("set_text", "set_checkbox", "set_combo")
            for s in done_steps
        )
        if run:
            rid = run["run_id"]
            self.journal.increment_counter(rid, "commands")
            if any_mutated:
                self.journal.patch_run(rid, dirty=1)
            if res.get("status") == "ok" and res.get("saved"):
                self.journal.increment_counter(rid, "saves")
                self.journal.patch_run(rid, dirty=0)

        self.audit.append(
            "config_action",
            run_id=run["run_id"] if run else None,
            command_id=cmd_id,
            action="apply_batch",
            target=current_tcode,
            details=f"{len(done_steps)} steps, saved={bool(res.get('saved'))}",
            status=res["status"],
        )
        self._post_check(res.get("state", {}), run)
        return {
            "status": res["status"],
            "command_id": cmd_id,
            "saved": bool(res.get("saved")),
            "steps": done_steps,
            "error": res.get("error"),
            "screen": wrap_untrusted(res.get("state", {}), provenance="sap_screen:wnd[0]"),
        }

    def apply_api(
        self,
        api_target: str,
        key: str,
        fields: dict[str, str],
        checkboxes: dict[str, bool],
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
        *,
        change_id: str | None = None,
    ) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "API config mutation requires an active approved run.")
        if run["saves"] >= pkg.max_saves:
            raise PolicyViolation("SAVE_BUDGET_EXHAUSTED", f"Run reached max_saves={pkg.max_saves}.", halt=True)
        matched_changes = [
            c for c in pkg.config_changes
            if (not change_id or c.id == change_id)
            and c.api_target == api_target
            and (not c.key or c.key == key)
        ]
        if not matched_changes:
            raise PolicyViolation(
                "API_TARGET_NOT_APPROVED",
                f"API target '{api_target}' with key '{key}' is not declared in package {pkg.id}.",
                halt=True,
            )
        for fname, val in fields.items():
            pkg.check_field_value(fname, str(val), change_id=change_id)
        for cname, sel in checkboxes.items():
            pkg.check_checkbox_value(cname, bool(sel), change_id=change_id)
        res = self.backend.apply_api_config(api_target, key, fields, checkboxes)
        if res["status"] == "ok":
            rid = run["run_id"]
            self.journal.increment_counter(rid, "saves")
            self.journal.increment_counter(rid, "commands")
        self.audit.append(
            "config_action",
            run_id=run["run_id"],
            action="apply_api",
            target=f"{api_target}/{key}",
            details=f"fields={sorted(fields.keys())}",
            status=res["status"],
        )
        return {"status": res["status"], "result": wrap_untrusted(res, provenance=f"sap_api:{api_target}")}

    def assign_transport(self, run: dict[str, Any] | None, pkg: ChangePackage | None) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "Transport assignment requires an active approved run.")
        if not pkg.customizing_transport:
            raise PolicyViolation("NO_TRANSPORT_IN_PACKAGE", "Package declares no customizing transport.", halt=True)
        res = self.backend.assign_transport(pkg.customizing_transport)
        self.audit.append(
            "transport_assigned",
            run_id=run["run_id"],
            kind="customizing",
            request=pkg.customizing_transport,
            status=res["status"],
        )
        if res["status"] != "ok":
            raise PolicyViolation("TRANSPORT_ASSIGN_FAILED", str(res.get("error", {}).get("message", "failed")), halt=True)
        return {
            "status": "ok",
            "request": pkg.customizing_transport,
            "note": "Assigned only. Transports are never released or imported by the agent.",
            "screen": wrap_untrusted(res.get("state", {}), provenance="sap_screen:wnd[0]"),
        }

    def verify(
        self,
        expectations: list[dict[str, Any]],
        run: dict[str, Any] | None,
        *,
        label: str = "config_verification",
        api_target: str | None = None,
        key: str | None = None,
    ) -> dict[str, Any]:
        if api_target and key:
            data = self.backend.read_api_config(api_target, key).get("entry") or {}
        else:
            screen = self.backend.read_screen()
            entries = screen.get("entries", {})
            if key:
                data = entries.get(key) or {}
            else:
                data = screen.get("fields") or {}
        checks = []
        for exp in expectations:
            fname = str(exp["field"]).upper()
            expected = exp["expected"]
            raw_actual = data.get(fname)
            actual = sanitize_value(raw_actual)
            checks.append({"field": fname, "expected": expected, "actual": actual, "passed": raw_actual == expected})
        passed = all(c["passed"] for c in checks) and bool(checks)
        active_run_id = run["run_id"] if run else None
        self.journal.save_verification(
            run_id=active_run_id,
            label=label,
            passed=passed,
            details={"checks": checks},
        )
        self.audit.append(
            "verification",
            run_id=active_run_id,
            label=label,
            passed=passed,
            checks=checks,
        )
        return {
            "status": "ok",
            "passed": passed,
            "checks": checks,
            "untrusted_checks": wrap_untrusted(checks, provenance=f"sap_verify:{api_target or key or label}"),
        }

    def diagnose(self) -> dict[str, Any]:
        state = self.backend.read_screen()
        sbar = state.get("statusbar", {})
        texts = [str(sbar.get("text", ""))]
        for p in state.get("popups", []):
            texts.append(str(p.get("title", "")))
            texts.extend(str(t) for t in p.get("texts", []))
        findings = []
        for pattern, category, action in DIAGNOSIS_RULES:
            if any(re.search(pattern, t, re.I) for t in texts):
                findings.append({"category": category, "action": action})
        order = ["stop", "decide", "fix_input", "retry_later", "info", "success"]
        recommended = min((f["action"] for f in findings), key=order.index, default="info")
        return {
            "status": "ok",
            "recommended_action": recommended,
            "must_stop": recommended in ("stop", "decide"),
            "findings": findings,
            "screen": wrap_untrusted(state, provenance="sap_diagnose"),
        }

    def recover(self, run: dict[str, Any] | None) -> dict[str, Any]:
        reconciled = []
        for cmd in self.journal.unresolved_commands():
            info = self.backend.command_ledger_status(cmd["command_id"])
            agent_state = info.get("state")
            if agent_state == "done":
                result = info.get("result") or {}
                self.journal.complete_dispatch(cmd["command_id"], "ok_late", result)
                if run and result.get("saved"):
                    rid = run["run_id"]
                    self.journal.increment_counter(rid, "saves")
                    self.journal.patch_run(rid, dirty=0)
            elif agent_state == "never_seen":
                self.journal.complete_dispatch(cmd["command_id"], "not_executed")
            elif agent_state == "started":
                self.journal.complete_dispatch(cmd["command_id"], "interrupted")
                if run:
                    self.journal.patch_run(
                        run["run_id"], status="halted", halted_reason=f"Command {cmd['command_id']} interrupted mid-execution."
                    )
            else:
                if run:
                    self.journal.patch_run(
                        run["run_id"], status="halted", halted_reason=f"Recovery could not reach agent for {cmd['command_id']}."
                    )
            reconciled.append({"command_id": cmd["command_id"], "agent_state": agent_state})
            self.audit.append("recovered", run_id=run["run_id"] if run else None, command_id=cmd["command_id"], agent_state=agent_state)
        return {"status": "ok", "reconciled": reconciled, "run": self.journal.run(run["run_id"]) if run else None}

    def _post_check(self, state: dict[str, Any], run: dict[str, Any] | None) -> None:
        info = state.get("info", {})
        # Fix S5: always check post-action transaction against blocked_transactions!
        self.policy.check_post_action_transaction(str(info.get("transaction", "")))
        texts = [str((state.get("statusbar") or {}).get("text", ""))]
        for p in state.get("popups", []) or []:
            texts.append(str(p.get("title", "")))
            texts.extend(str(t) for t in p.get("texts", []))
        reason = self.policy.halt_reason(texts)
        if reason:
            raise PolicyViolation("HALT_PATTERN_TRIGGERED", reason, halt=True)
