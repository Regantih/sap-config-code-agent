"""Issue-to-Fix pipeline service: analyze -> redact -> replicate masked data -> repro -> fix -> report."""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

from ..code_mod.backend import AdtBackend
from ..config_mod.backend import ConfigBackend
from ..core.audit import AuditLog
from ..core.journal import Journal
from ..core.policy import Policy, PolicyViolation
from ..core.sanitize import clean_text, wrap_untrusted
from ..llm.provider import LlmProvider
from ..llm.reasoning import reason_fit_gap, reason_root_cause
from .analyzer import MockVideoAnalyzer, VideoAnalyzer
from .redactor import redact_analysis, redact_text

PIPELINE_STAGES = (
    "intake",
    "understand",
    "replicate_data",
    "plan_package",
    "approve",
    "implement",
    "test",
    "verify",
    "deliver_report",
)


class IssueToFixService:
    def __init__(
        self,
        policy: Policy,
        journal: Journal,
        audit: AuditLog,
        config_backend: ConfigBackend,
        adt_backend: AdtBackend,
        analyzer: VideoAnalyzer | None = None,
        llm_provider: LlmProvider | None = None,
    ):
        self.policy = policy
        self.journal = journal
        self.audit = audit
        self.config_backend = config_backend
        self.adt_backend = adt_backend
        self.analyzer: VideoAnalyzer | None = analyzer or (
            MockVideoAnalyzer() if policy.backend == "mock" else None
        )
        self.llm_provider = llm_provider
        self.issues_dir = policy.state_dir / "issues"
        self.issues_dir.mkdir(parents=True, exist_ok=True)

    def _issue_path(self, issue_id: str) -> Path:
        return self.issues_dir / f"{issue_id}.json"

    def _save_issue(self, issue: dict[str, Any]) -> None:
        self._issue_path(issue["issue_id"]).write_text(
            json.dumps(issue, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def _load_issue(self, issue_id: str) -> dict[str, Any]:
        path = self._issue_path(issue_id)
        if not path.exists():
            raise PolicyViolation("ISSUE_NOT_FOUND", f"No issue record '{issue_id}'.")
        return json.loads(path.read_text(encoding="utf-8"))

    def analyze_recording(self, recording_path: str, transcript: str | None = None) -> dict[str, Any]:
        if self.analyzer is None:
            raise PolicyViolation(
                "LLM_ANALYZER_NOT_CONFIGURED",
                "Real video analysis requires llm_provider ('anthropic' or 'openai') with ANTHROPIC_API_KEY or OPENAI_API_KEY.",
            )
        raw = self.analyzer.analyze(Path(recording_path), transcript=transcript)
        redacted, pii_counts = redact_analysis(raw)
        issue_id = "ISS-" + uuid.uuid4().hex[:8].upper()
        steps = [
            f"t={f['timestamp_s']}s: Open {f['tcode']} ({f['screen_title']}) -> {f['statusbar'].get('type', '')} "
            f"{f['statusbar'].get('id', '')} {f['statusbar'].get('number', '')} {f['statusbar'].get('text', '')}".strip()
            for f in redacted["frames"]
        ]
        issue = {
            "work_id": issue_id,
            "work_type": "fix",
            "stage": "understand",
            "issue_id": issue_id,
            **redacted,
            "steps_to_reproduce": steps,
            "redaction_summary": pii_counts,
            "reproduced": False,
            "regression_passed": False,
            "root_cause": None,
            "conflicts": [],
        }
        self._save_issue(issue)
        self.audit.append(
            "issue_analyzed",
            issue_id=issue_id,
            observed_sid=raw.observed_sid,
            pii_redacted=pii_counts,
            frame_count=len(redacted["frames"]),
        )
        return {
            "status": "ok",
            "issue_id": issue_id,
            "redaction_summary": pii_counts,
            "note": f"Observed in {raw.observed_sid}/{raw.observed_client}; production is NEVER connected to. All work runs in sandbox.",
            "issue": wrap_untrusted(issue, provenance=f"recording:{issue_id}"),
        }

    def propose_master_data_package(
        self,
        issue_id: str,
        sandbox_sid: str,
        sandbox_client: str,
        customizing_transport: str,
    ) -> dict[str, Any]:
        # Strictly verify sandbox — never allow production SID!
        sb = self.policy.check_sandbox(sandbox_sid, sandbox_client)
        issue = self._load_issue(issue_id)
        pkg_id = f"MD-{issue_id}"
        lines = [
            "[package]",
            f'id = "{pkg_id}"',
            f'title = "Masked master data replication for {issue_id}"',
            f'description = "Minimal masked master data derived from redacted recording {issue_id}."',
            f'sid = "{sb.sid}"',
            f'client = "{sb.client}"',
            "max_saves = 5",
            'expires = "2027-12-31"',
            "",
            "[transports]",
            f'customizing = "{customizing_transport}"',
            "",
        ]
        for idx, md in enumerate(issue.get("master_data_needed", []), 1):
            api_target = f"odata:YY1_MASKED_{md['entity']}"
            fields_toml = ", ".join(f"{json.dumps(str(k).upper())} = {json.dumps(str(v))}" for k, v in md["fields"].items())
            lines += [
                "[[config_changes]]",
                f'id = "md-{idx}"',
                f"object = {json.dumps('Masked ' + str(md['entity']))}",
                f"key = {json.dumps(str(md['masked_id']))}",
                f"api_target = {json.dumps(api_target)}",
                f"fields = {{ {fields_toml} }}",
                "",
            ]
        toml_text = "\n".join(lines)
        target = self.policy.packages_dir / "proposed" / f"md-{issue_id.lower()}.toml"
        os.makedirs(target.parent, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            fh.write(toml_text)
        issue["master_data_package"] = {"id": pkg_id, "path": str(target)}
        self._save_issue(issue)
        self.audit.append("issue_master_data_proposed", issue_id=issue_id, package_id=pkg_id, path=str(target))
        return {
            "status": "ok",
            "issue_id": issue_id,
            "package_id": pkg_id,
            "path": str(target),
            "toml_text": toml_text,
            "next_step": f"Human reviews masked data and runs: sapcc approve {target}",
        }

    def reproduce_in_sandbox(self, issue_id: str) -> dict[str, Any]:
        issue = self._load_issue(issue_id)
        missing: list[str] = []
        # Verify masked master data was replicated into the sandbox first.
        for md in issue.get("master_data_needed", []):
            api_target = f"odata:YY1_MASKED_{md['entity']}"
            check = self.config_backend.read_api_config(api_target, md["masked_id"])
            if not check.get("found"):
                missing.append(f"Master data {md['entity']} '{md['masked_id']}' not found in sandbox ({api_target}).")
        if missing:
            self.audit.append("issue_repro_blocked", issue_id=issue_id, missing=missing)
            return {
                "status": "ok",
                "issue_id": issue_id,
                "reproduced": False,
                "must_stop": True,
                "missing_prerequisites": missing,
                "next_step": "Replicate missing masked master data in sandbox before reproducing.",
            }

        # Check whether the defect currently manifests in sandbox (config missing or code broken).
        defects_observed: list[str] = []
        for obj in issue.get("suspected_objects", []):
            if obj.get("kind") == "config":
                tcode = obj.get("transaction", "OBB8")
                self.policy.check_transaction(tcode)
                self.config_backend.start_transaction(tcode, allow_leave=True)
                screen = self.config_backend.read_screen()
                if obj.get("key") not in screen.get("entries", {}):
                    defects_observed.append(f"Config key {obj.get('object')}/{obj.get('key')} missing in {tcode}.")
            elif obj.get("kind") == "code":
                try:
                    code_obj = self.adt_backend.read_object(obj["object_type"], obj["object_name"])
                    if not code_obj.get("active"):
                        defects_observed.append(f"Code {obj['object_type']}:{obj['object_name']} is inactive.")
                except KeyError:
                    defects_observed.append(f"Code {obj['object_type']}:{obj['object_name']} missing in sandbox.")

        reproduced = len(defects_observed) > 0
        issue["reproduced"] = reproduced
        issue["repro_defects"] = defects_observed
        self._save_issue(issue)
        self.audit.append("issue_reproduced", issue_id=issue_id, reproduced=reproduced, defects=defects_observed)
        return {
            "status": "ok",
            "issue_id": issue_id,
            "reproduced": reproduced,
            "defects_observed": defects_observed,
            "must_stop": not reproduced,
            "note": "Reproduced in sandbox." if reproduced else "Could not reproduce in sandbox; stop and report.",
        }

    def root_cause_and_check_conflicts(self, issue_id: str) -> dict[str, Any]:
        issue = self._load_issue(issue_id)
        if not issue.get("reproduced"):
            raise PolicyViolation("ISSUE_NOT_REPRODUCED", f"Reproduce {issue_id} in sandbox before root-causing.")
        has_cfg = any(o.get("kind") == "config" for o in issue.get("suspected_objects", []))
        has_code = any(o.get("kind") == "code" for o in issue.get("suspected_objects", []))
        kind = "config+code" if (has_cfg and has_code) else ("config" if has_cfg else "code")
        conflicts = [
            {
                "severity": "medium",
                "type": "customizing_overlap",
                "object": "V_T052",
                "detail": "Verify no parallel customizing request modifies T052 payment terms in QA.",
            },
            {
                "severity": "low",
                "type": "transport_dependency",
                "object": "CLAS:ZCL_PAYMENT_HELPER",
                "detail": "Ensure customizing transport (V_T052) imports before workbench transport in QA/PRD.",
            },
        ]
        issue["root_cause"] = {
            "classification": kind,
            "summary": f"Root cause classified as {kind}: " + "; ".join(issue.get("repro_defects", [])),
        }
        if self.llm_provider is not None:
            llm_rc = reason_root_cause(self.llm_provider, issue, conflicts)
            issue["root_cause"]["classification"] = llm_rc["root_cause"]
            issue["root_cause"]["llm_reasoning"] = llm_rc
            issue["root_cause"]["provider"] = self.llm_provider.name
        issue["conflicts"] = conflicts
        self._save_issue(issue)
        self.audit.append("issue_root_caused", issue_id=issue_id, classification=kind, conflict_count=len(conflicts))
        return {
            "status": "ok",
            "issue_id": issue_id,
            "root_cause": issue["root_cause"],
            "conflicts": conflicts,
        }

    def verify_regression(self, issue_id: str, run: dict[str, Any] | None) -> dict[str, Any]:
        issue = self._load_issue(issue_id)
        checks = []
        for obj in issue.get("suspected_objects", []):
            if obj.get("kind") == "config":
                tcode = obj.get("transaction", "OBB8")
                self.policy.check_transaction(tcode)
                self.config_backend.start_transaction(tcode, allow_leave=True)
                entries = self.config_backend.read_screen().get("entries", {})
                row = entries.get(obj.get("key"))
                expected_fields = obj.get("expected_fields") or {}
                if row is None:
                    checks.append({"field": f"{tcode}:{obj.get('key')}", "expected": "present", "actual": "missing", "passed": False})
                elif expected_fields:
                    for ef, ev in expected_fields.items():
                        act = row.get(ef)
                        checks.append({"field": f"{tcode}:{obj.get('key')}.{ef}", "expected": ev, "actual": act, "passed": act == ev})
                else:
                    checks.append({"field": f"{tcode}:{obj.get('key')}", "expected": "present", "actual": "present", "passed": True})
            elif obj.get("kind") == "code":
                try:
                    code_obj = self.adt_backend.read_object(obj["object_type"], obj["object_name"])
                    src = str(code_obj.get("source", ""))
                    active = bool(code_obj.get("active")) and bool(src.strip())
                    syn = self.adt_backend.syntax_check(obj["object_type"], obj["object_name"])
                    unit = self.adt_backend.run_unit_tests(obj["object_type"], obj["object_name"])
                    ok_code = active and bool(syn.get("passed")) and bool(unit.get("passed"))
                    actual_state = "active+verified" if ok_code else ("active_failed_checks" if active else "inactive")
                    checks.append({"field": f"{obj['object_type']}:{obj['object_name']}", "expected": "active+verified", "actual": actual_state, "passed": ok_code})
                except KeyError:
                    checks.append({"field": f"{obj['object_type']}:{obj['object_name']}", "expected": "active+verified", "actual": "missing", "passed": False})
        passed = bool(checks) and all(c["passed"] for c in checks)
        issue["regression_passed"] = passed
        issue["regression_checks"] = checks
        self._save_issue(issue)
        self.journal.save_verification(
            run_id=run["run_id"] if run else None,
            label=f"regression:{issue_id}",
            passed=passed,
            details={"checks": checks},
        )
        self.audit.append("issue_regression_verified", run_id=run["run_id"] if run else None, issue_id=issue_id, passed=passed)
        return {"status": "ok", "issue_id": issue_id, "regression_passed": passed, "checks": checks}

    # --- Request-to-Build front door (work_type = "build") ---
    def intake_request(
        self,
        title: str,
        requirement_text: str,
        *,
        spec_path: str | None = None,
        recording_path: str | None = None,
    ) -> dict[str, Any]:
        counts: dict[str, int] = {}
        body = requirement_text
        if spec_path:
            allowed_root = self.policy.packages_dir.resolve()
            sp = Path(spec_path).resolve()
            try:
                sp.relative_to(allowed_root)
            except ValueError as exc:
                raise PolicyViolation(
                    "SPEC_PATH_OUTSIDE_PACKAGES_DIR",
                    f"Spec path must reside inside {allowed_root}.",
                ) from exc
            if sp.exists() and sp.is_file():
                body = body + "\n" + clean_text(sp.read_text(encoding="utf-8"))
        if recording_path:
            raw = self.analyzer.analyze(Path(recording_path))
            rec_data, rec_counts = redact_analysis(raw)
            for k, v in rec_counts.items():
                counts[k] = counts.get(k, 0) + v
            body = body + "\n" + rec_data.get("transcript", "")

        clean_title = clean_text(redact_text(title, counts))
        clean_body = clean_text(redact_text(body, counts))
        work_id = "REQ-" + uuid.uuid4().hex[:8].upper()

        combined = f"{clean_title}\n{clean_body}"
        tcode_match = re.search(r"\b(OBB8|OBA3|OB52|OX02|OVX5|FBZP)\b", combined, re.I)
        key_match = re.search(r"\b([ZY][0-9A-Z]{2,6})\b", combined)
        cds_match = re.search(r"\b(Z[IC]_[A-Z0-9_]{3,28})\b", combined)
        clas_match = re.search(r"\b(ZCL_[A-Z0-9_]{3,26})\b", combined)

        impacted_objects: list[dict[str, Any]] = []
        acceptance_criteria: list[dict[str, Any]] = []
        if tcode_match or key_match:
            tc = tcode_match.group(1).upper() if tcode_match else "OBB8"
            key_val = key_match.group(1).upper() if key_match else "ZNEW"
            impacted_objects.append({"kind": "config", "object": "V_T052" if tc == "OBB8" else f"VIEW_{tc}", "key": key_val, "transaction": tc})
            acceptance_criteria.append(
                {"id": f"AC-{len(acceptance_criteria) + 1}", "description": f"Customizing key {key_val} exists and is verified in {tc}.", "kind": "config", "transaction": tc, "key": key_val}
            )
        if cds_match:
            cds_name = cds_match.group(1).upper()
            impacted_objects.append({"kind": "code", "object_type": "DDLS", "object_name": cds_name, "extension_type": "CDS"})
            acceptance_criteria.append(
                {"id": f"AC-{len(acceptance_criteria) + 1}", "description": f"CDS view {cds_name} is active with clean ATC.", "kind": "code", "object_type": "DDLS", "object_name": cds_name}
            )
        if clas_match:
            cls_name = clas_match.group(1).upper()
            impacted_objects.append({"kind": "code", "object_type": "CLAS", "object_name": cls_name, "extension_type": "ABAP"})
            acceptance_criteria.append(
                {"id": f"AC-{len(acceptance_criteria) + 1}", "description": f"ABAP class {cls_name} passes ATC & ABAP Unit.", "kind": "code", "object_type": "CLAS", "object_name": cls_name}
            )
        if not impacted_objects:
            impacted_objects.append({"kind": "code", "object_type": "CLAS", "object_name": "ZCL_CUSTOM_REQ", "extension_type": "ABAP"})
            acceptance_criteria.append(
                {"id": "AC-1", "description": "Custom implementation passes ATC, ABAP Unit, and scenario verification.", "kind": "code", "object_type": "CLAS", "object_name": "ZCL_CUSTOM_REQ"}
            )

        user_story = (
            f"As an SAP business user, I want {clean_title.lower()} "
            f"so that the requested process runs cleanly in S/4HANA."
        )
        master_data_needed = [
            {
                "entity": "CUSTOMER",
                "masked_id": "C_MASK_01",
                "fields": {"NAME1": "MASKED_CUSTOMER_01", "REF_REQ": work_id},
            }
        ]
        item = {
            "work_id": work_id,
            "issue_id": work_id,
            "work_type": "build",
            "stage": "understand",
            "title": clean_title,
            "requirement": clean_body,
            "user_story": user_story,
            "acceptance_criteria": acceptance_criteria,
            "suspected_objects": impacted_objects,
            "master_data_needed": master_data_needed,
            "observed_source_sid": "N/A",
            "observed_source_client": "N/A",
            "production_access_blocked": True,
            "expected": user_story,
            "actual": "New functionality not yet built in sandbox.",
            "redaction_summary": counts,
            "fit_gap": None,
            "conflicts": [],
            "regression_passed": False,
        }
        self._save_issue(item)
        self.audit.append("request_intake", work_id=work_id, title=clean_title, pii_redacted=counts)
        return {
            "status": "ok",
            "work_id": work_id,
            "work_type": "build",
            "stage": "understand",
            "redaction_summary": counts,
            "work_item": wrap_untrusted(item, provenance=f"request:{work_id}"),
        }

    def fit_gap_analysis(self, work_id: str) -> dict[str, Any]:
        item = self._load_issue(work_id)
        decisions = []
        for obj in item.get("suspected_objects", []):
            if obj.get("kind") == "config":
                decisions.append(
                    {
                        "object": f"{obj.get('object')}/{obj.get('key')}",
                        "approach": "standard_config",
                        "rationale": f"Maintain via standard SPRO/IMG transaction {obj.get('transaction', 'OBB8')}.",
                    }
                )
            else:
                ext = obj.get("extension_type", "ABAP")
                approach = "extension" if ext in ("BAdI", "RAP", "CDS") else "custom_code"
                decisions.append(
                    {
                        "object": f"{obj.get('object_type')}:{obj.get('object_name')}",
                        "approach": approach,
                        "rationale": f"Clean-core {ext} extension in customer Z* namespace via ADT.",
                    }
                )
        conflicts = [
            {
                "severity": "medium",
                "type": "customizing_overlap",
                "object": "V_T052",
                "detail": "Check open customizing transports touching payment terms (T052).",
            },
            {
                "severity": "low",
                "type": "version_clash",
                "object": "DDLS:ZI_PAYMENT_TERM_EXT",
                "detail": "Confirm no existing CDS view with name ZI_PAYMENT_TERM_EXT in QA/PRD.",
            },
        ]
        item["fit_gap"] = {
            "summary": "Hybrid clean-core design: standard IMG config + CDS/ABAP extension.",
            "decisions": decisions,
        }
        if self.llm_provider is not None:
            llm_fg = reason_fit_gap(self.llm_provider, item, conflicts)
            item["fit_gap"]["llm_reasoning"] = llm_fg
            item["fit_gap"]["provider"] = self.llm_provider.name
            item["fit_gap"]["summary"] = llm_fg["recommended_approach"]
            item["fit_gap"]["decisions"] = [
                {
                    "object": e["object"],
                    "approach": e["classification"],
                    "rationale": e["rationale"],
                }
                for e in llm_fg["entries"]
            ]
        item["conflicts"] = conflicts
        item["stage"] = "plan_package"
        self._save_issue(item)
        self.audit.append("request_fit_gap", work_id=work_id, decision_count=len(decisions), conflict_count=len(conflicts))
        return {
            "status": "ok",
            "work_id": work_id,
            "fit_gap": item["fit_gap"],
            "conflicts": conflicts,
        }

    def generate_fix_report(
        self, issue_id: str, *, customizing_transport: str = "", workbench_transport: str = ""
    ) -> dict[str, Any]:
        issue = self._load_issue(issue_id)
        work_type = issue.get("work_type", "fix")
        heading = "Request-to-Build Delivery Report" if work_type == "build" else "Issue-to-Fix Delivery Report"
        issue["stage"] = "deliver_report"
        self._save_issue(issue)
        lines = [
            f"# {heading}: {issue_id}",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Work Item Type | `{work_type}` |",
            f"| Pipeline Stages | `{' -> '.join(PIPELINE_STAGES)}` |",
            f"| Observed Source | `{issue.get('observed_source_sid', 'N/A')}/{issue.get('observed_source_client', 'N/A')}` (Production NEVER connected) |",
            f"| PII Redacted | `{json.dumps(issue.get('redaction_summary', {}))}` |",
            f"| Verified / Regression Passed | **{issue.get('regression_passed')}** |",
            f"| Customizing Transport | `{customizing_transport or '—'}` (assigned only; never released) |",
            f"| Workbench Transport | `{workbench_transport or '—'}` (assigned only; never released) |",
            "",
            "## Functional & Technical Specification",
        ]
        if work_type == "build":
            lines += [
                f"- **User Story:** {issue.get('user_story', '')}",
                f"- **Fit-Gap Summary:** {(issue.get('fit_gap') or {}).get('summary', 'Pending')}",
            ]
            for d in (issue.get("fit_gap") or {}).get("decisions", []):
                lines.append(f"  - `{d['object']}` -> **{d['approach']}**: {d['rationale']}")
        else:
            lines += [
                f"- **Expected:** {issue['expected']}",
                f"- **Actual:** {issue['actual']}",
                f"- **Root Cause:** `{(issue.get('root_cause') or {}).get('classification', 'unknown')}` — {(issue.get('root_cause') or {}).get('summary', '')}",
            ]
        lines += ["", "## Test & Verification Evidence"]
        for chk in issue.get("regression_checks", []):
            lines.append(f"- `{chk['field']}`: expected `{chk['expected']}`, actual `{chk['actual']}` -> **{'PASS' if chk['passed'] else 'FAIL'}**")
        lines += ["", "## Conflicts Detected"]
        for c in issue.get("conflicts", []):
            lines.append(f"- **[{c['severity'].upper()}]** `{c['object']}` ({c['type']}): {c['detail']}")
        lines += [
            "",
            "## Approvals Required Before QA/Production Import",
            "- Functional Owner sign-off on customizing & acceptance criteria.",
            "- ABAP Lead sign-off on code diff, ATC clean result, and ABAP Unit coverage.",
            "- Transport Owner manual release & Basis import scheduling (agent never releases/imports).",
            "",
            "## Risks & Recommendations",
            "- Import customizing transport before workbench transport to avoid missing-key dependency errors.",
            "- Re-run automated scenario verification in QA with anonymized test data before production cutover.",
            "",
        ]
        md = "\n".join(lines)
        prefix = "build-report" if work_type == "build" else "fix-report"
        out_path = self.policy.state_dir / "records" / f"{prefix}-{issue_id}.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        self.audit.append("work_delivery_report_generated", work_id=issue_id, work_type=work_type, path=str(out_path))
        return {"status": "ok", "work_id": issue_id, "issue_id": issue_id, "work_type": work_type, "path": str(out_path), "markdown": md}
