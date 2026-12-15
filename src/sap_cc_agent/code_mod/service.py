"""ABAP Code service enforcing namespace, package scope, diff review, ATC, Unit, and deletion gates."""

from __future__ import annotations

import difflib
import hashlib
from typing import Any

from ..core.audit import AuditLog
from ..core.journal import Journal
from ..core.packages import ChangePackage
from ..core.policy import Policy, PolicyViolation
from ..core.sanitize import wrap_untrusted
from .backend import AdtBackend


def _source_hash(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


class CodeService:
    def __init__(self, policy: Policy, journal: Journal, audit: AuditLog, backend: AdtBackend):
        self.policy = policy
        self.journal = journal
        self.audit = audit
        self.backend = backend

    def search(self, query: str, object_type: str | None = None) -> dict[str, Any]:
        hits = self.backend.search_objects(query, object_type)
        self.audit.append("code_search", query=query, object_type=object_type, count=len(hits))
        return {"status": "ok", "results": wrap_untrusted(hits, provenance="sap_adt_search")}

    def read(self, object_type: str, object_name: str) -> dict[str, Any]:
        otype, oname = object_type.upper(), object_name.upper()
        obj = self.backend.read_object(otype, oname)
        self.audit.append("code_read", object_key=f"{otype}:{oname}")
        return {"status": "ok", "object": wrap_untrusted(obj, provenance=f"sap_adt:{otype}:{oname}")}

    def diff(
        self,
        object_type: str,
        object_name: str,
        proposed_source: str,
        run: dict[str, Any] | None,
    ) -> dict[str, Any]:
        self.policy.require_mode("plan")
        otype, oname = self.policy.check_abap_object_name(object_type, object_name)
        key = f"{otype}:{oname}"
        try:
            current_source = self.backend.read_object(otype, oname).get("source", "")
        except KeyError:
            current_source = ""
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404:
                current_source = ""
            else:
                raise
        diff_lines = list(
            difflib.unified_diff(
                current_source.splitlines(keepends=True),
                proposed_source.splitlines(keepends=True),
                fromfile=f"a/{key}",
                tofile=f"b/{key}",
            )
        )
        diff_text = "".join(diff_lines)
        src_hash = _source_hash(proposed_source)
        if run:
            self.journal.set_code_gate(
                run["run_id"], key, source_hash=src_hash, diff_reviewed=True
            )
        self.audit.append(
            "code_diff",
            run_id=run["run_id"] if run else None,
            object_key=key,
            source_hash=src_hash,
            diff_lines=len(diff_lines),
            summary=f"{len(diff_lines)} diff lines",
        )
        return {
            "status": "ok",
            "object_key": key,
            "source_hash": src_hash,
            "diff": wrap_untrusted(diff_text, provenance=f"sap_adt_diff:{key}"),
        }

    def _require_workbench_transport(self, pkg: ChangePackage) -> str:
        if not pkg.workbench_transport:
            raise PolicyViolation(
                "NO_WORKBENCH_TRANSPORT",
                f"Package {pkg.id} declares no workbench transport request.",
                halt=True,
            )
        info = self.backend.get_transport_info(pkg.workbench_transport)
        if not info.get("modifiable"):
            raise PolicyViolation(
                "TRANSPORT_NOT_MODIFIABLE",
                f"Workbench transport {pkg.workbench_transport} is not modifiable (status={info.get('status')}).",
                halt=True,
            )
        return pkg.workbench_transport

    def create(
        self,
        object_type: str,
        object_name: str,
        source: str,
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
        *,
        description: str = "",
    ) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "Creating ABAP objects requires an active approved run.")
        otype, oname = self.policy.check_abap_object_name(object_type, object_name)
        spec = pkg.check_code_object(otype, oname, action="create")
        tr = self._require_workbench_transport(pkg)
        key = f"{otype}:{oname}"
        gate = self.journal.get_code_gate(run["run_id"], key)
        src_hash = _source_hash(source)
        if not gate or not gate["diff_reviewed"] or gate.get("source_hash") != src_hash:
            raise PolicyViolation(
                "DIFF_REVIEW_REQUIRED",
                f"Call sap_code_diff on {key} with the exact source before creating it.",
            )
        res = self.backend.create_object(
            otype, oname, spec.abap_package, description or spec.description, source, tr
        )
        self.journal.increment_counter(run["run_id"], "commands")
        self.journal.set_code_gate(run["run_id"], key, source_hash=src_hash, diff_reviewed=True, reset_checks=True)
        self.audit.append(
            "code_create",
            run_id=run["run_id"],
            object_key=key,
            abap_package=spec.abap_package,
            transport_request=tr,
            status=res["status"],
            summary=f"Created in {spec.abap_package} on {tr}",
        )
        self.audit.append(
            "transport_assigned",
            run_id=run["run_id"],
            kind="workbench",
            request=tr,
            object_key=key,
            status="ok",
        )
        return {"status": "ok", "object_key": key, "transport_request": tr, "active": False}

    def edit(
        self,
        object_type: str,
        object_name: str,
        source: str,
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
    ) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "Editing ABAP objects requires an active approved run.")
        otype, oname = self.policy.check_abap_object_name(object_type, object_name)
        pkg.check_code_object(otype, oname, action="edit")
        tr = self._require_workbench_transport(pkg)
        key = f"{otype}:{oname}"
        gate = self.journal.get_code_gate(run["run_id"], key)
        src_hash = _source_hash(source)
        if not gate or not gate["diff_reviewed"] or gate.get("source_hash") != src_hash:
            raise PolicyViolation(
                "DIFF_REVIEW_REQUIRED",
                f"Call sap_code_diff on {key} with the exact source before editing it.",
            )
        res = self.backend.update_object(otype, oname, source, tr)
        self.journal.increment_counter(run["run_id"], "commands")
        self.journal.set_code_gate(run["run_id"], key, source_hash=src_hash, diff_reviewed=True, reset_checks=True)
        self.audit.append(
            "code_edit",
            run_id=run["run_id"],
            object_key=key,
            transport_request=tr,
            status=res["status"],
            summary=f"Updated on {tr}",
        )
        return {"status": "ok", "object_key": key, "transport_request": tr, "active": False}

    def syntax_check(self, object_type: str, object_name: str, run: dict[str, Any] | None) -> dict[str, Any]:
        otype, oname = object_type.upper(), object_name.upper()
        key = f"{otype}:{oname}"
        res = self.backend.syntax_check(otype, oname)
        passed = bool(res.get("passed"))
        if run:
            self.journal.set_code_gate(run["run_id"], key, syntax_passed=passed)
        self.audit.append(
            "code_syntax",
            run_id=run["run_id"] if run else None,
            object_key=key,
            passed=passed,
            summary="PASS" if passed else f"FAIL ({len(res.get('errors', []))} errors)",
        )
        return {"status": "ok", "object_key": key, "passed": passed, "details": wrap_untrusted(res, provenance=f"sap_adt_syntax:{key}")}

    def run_atc(
        self,
        object_type: str,
        object_name: str,
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
    ) -> dict[str, Any]:
        otype, oname = object_type.upper(), object_name.upper()
        key = f"{otype}:{oname}"
        max_prio = pkg.max_atc_priority if pkg else self.policy.max_atc_priority_block
        res = self.backend.run_atc(otype, oname)
        findings = res.get("findings", [])
        blocking = [f for f in findings if int(f.get("priority", 99)) <= max_prio]
        passed = len(blocking) == 0
        if run:
            self.journal.set_code_gate(run["run_id"], key, atc_passed=passed)
        self.audit.append(
            "code_atc",
            run_id=run["run_id"] if run else None,
            object_key=key,
            passed=passed,
            blocking_count=len(blocking),
            summary="PASS" if passed else f"BLOCKED ({len(blocking)} findings <= P{max_prio})",
        )
        return {
            "status": "ok",
            "object_key": key,
            "passed": passed,
            "max_priority_blocked": max_prio,
            "blocking_count": len(blocking),
            "details": wrap_untrusted(res, provenance=f"sap_adt_atc:{key}"),
        }

    def run_unit_tests(
        self, object_type: str, object_name: str, run: dict[str, Any] | None
    ) -> dict[str, Any]:
        otype, oname = object_type.upper(), object_name.upper()
        key = f"{otype}:{oname}"
        res = self.backend.run_unit_tests(otype, oname)
        passed = bool(res.get("passed"))
        if run:
            self.journal.set_code_gate(run["run_id"], key, unit_passed=passed)
        self.audit.append(
            "code_unit",
            run_id=run["run_id"] if run else None,
            object_key=key,
            passed=passed,
            passed_count=res.get("passed_count", 0),
            summary=f"PASS ({res.get('passed_count', 0)} tests)" if passed else f"FAIL ({len(res.get('failures', []))} failures)",
        )
        return {"status": "ok", "object_key": key, "passed": passed, "details": wrap_untrusted(res, provenance=f"sap_adt_unit:{key}")}

    def activate(
        self,
        object_type: str,
        object_name: str,
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
    ) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "Activation requires an active approved run.")
        otype, oname = self.policy.check_abap_object_name(object_type, object_name)
        pkg.check_code_object(otype, oname, action="activate")
        if run["saves"] >= pkg.max_saves:
            raise PolicyViolation("SAVE_BUDGET_EXHAUSTED", f"Run reached max_saves={pkg.max_saves}.", halt=True)
        key = f"{otype}:{oname}"
        gate = self.journal.get_code_gate(run["run_id"], key) or {}
        if not gate.get("diff_reviewed"):
            raise PolicyViolation("GATE_DIFF_MISSING", f"Cannot activate {key}: diff review gate not passed.")
        if not gate.get("syntax_passed"):
            raise PolicyViolation("GATE_SYNTAX_FAILED", f"Cannot activate {key}: syntax check gate not passed.")
        if (pkg.require_atc or self.policy.max_atc_priority_block > 0) and not gate.get("atc_passed"):
            raise PolicyViolation("GATE_ATC_FAILED", f"Cannot activate {key}: ATC quality gate not passed.")
        if (pkg.require_unit_tests or self.policy.require_unit_tests_pass) and not gate.get("unit_passed"):
            raise PolicyViolation("GATE_UNIT_FAILED", f"Cannot activate {key}: ABAP Unit test gate not passed.")
        res = self.backend.activate_object(otype, oname)
        self.journal.set_code_gate(run["run_id"], key, activated=True)
        self.journal.increment_counter(run["run_id"], "saves")
        self.audit.append(
            "code_activate",
            run_id=run["run_id"],
            object_key=key,
            status=res["status"],
            summary="Activated after passing all quality gates",
        )
        return {"status": "ok", "object_key": key, "active": True}

    def delete(
        self,
        object_type: str,
        object_name: str,
        run: dict[str, Any] | None,
        pkg: ChangePackage | None,
    ) -> dict[str, Any]:
        self.policy.require_mode("change")
        if not run or not pkg or run["status"] != "active":
            raise PolicyViolation("NO_ACTIVE_RUN", "Deletion requires an active approved run.")
        otype, oname = self.policy.check_abap_object_name(object_type, object_name)
        pkg.check_code_deletion(otype, oname)
        tr = self._require_workbench_transport(pkg)
        key = f"{otype}:{oname}"
        res = self.backend.delete_object(otype, oname, tr)
        self.audit.append(
            "code_delete",
            run_id=run["run_id"],
            object_key=key,
            transport_request=tr,
            status=res["status"],
            summary=f"Deleted with explicit approval on {tr}",
        )
        return {"status": "ok", "deleted": key, "transport_request": tr}
