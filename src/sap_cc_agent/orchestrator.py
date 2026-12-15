"""Unified orchestrator combining Governance Core, ConfigService, and CodeService."""

from __future__ import annotations

import os
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from .code_mod.adt_http import HttpAdtBackend
from .code_mod.backend import AdtBackend
from .code_mod.mock_backend import MockAdtBackend
from .code_mod.service import CodeService
from .config_mod.backend import ConfigBackend
from .config_mod.mock_backend import MockConfigBackend
from .config_mod.odata_backend import (
    DEFAULT_HUB_BASE_URL,
    ODataClient,
    ODataConfig,
    ODataConfigBackend,
    replicate_hub_master_data,
)
from .config_mod.sapgui_win import WindowsSapGuiBackend
from .config_mod.service import ConfigService
from .core.audit import AuditLog
from .core.docs_gen import build_delivery_record
from .core.envelope import load_master_key, utcnow_iso
from .core.journal import Journal
from .core.packages import ApprovalStore, ChangePackage, discover_packages
from .core.policy import Policy, PolicyViolation, validate_safe_name
from .issue_mod.analyzer import VideoAnalyzer
from .issue_mod.service import IssueToFixService
from .llm.provider import LlmProvider, build_llm_provider
from .llm.reasoning import LlmVideoAnalyzer
from .ml.tabpfn_service import screen_master_data, triage_work_item


class SapOrchestrator:
    def __init__(
        self,
        policy: Policy,
        *,
        signing_key: bytes | None = None,
        config_backend: ConfigBackend | None = None,
        adt_backend: AdtBackend | None = None,
        video_analyzer: VideoAnalyzer | None = None,
        llm_provider: LlmProvider | None = None,
    ):
        self.policy = policy
        os.makedirs(policy.state_dir, exist_ok=True)
        self.signing_key = signing_key or load_master_key(policy.key_file)
        self.journal = Journal(policy.state_dir / "execution_journal.db")
        self.audit = AuditLog(policy.state_dir / "audit" / "audit.jsonl", self.signing_key)
        self.approvals = ApprovalStore(policy.state_dir, self.signing_key)
        default_sid = policy.sandboxes[0].sid if policy.sandboxes else "S4S"
        default_client = policy.sandboxes[0].client if policy.sandboxes else "100"
        all_sandboxes = [(s.sid, s.client) for s in policy.sandboxes] or [(default_sid, default_client)]

        cfg_mode = (policy.config_backend or policy.backend or "mock").lower()
        adt_mode = (policy.adt_backend or policy.backend or "mock").lower()
        self._adt_is_injected = adt_backend is not None

        if config_backend is not None:
            self.config_backend: ConfigBackend = config_backend
        elif cfg_mode in ("odata", "live"):
            sb0 = policy.sandboxes[0] if policy.sandboxes else None
            odata_url = (sb0.odata_url if sb0 and sb0.odata_url else "") or os.environ.get(
                "SAP_ODATA_BASE_URL", DEFAULT_HUB_BASE_URL
            )
            auth_mode = (sb0.odata_auth_mode if sb0 and sb0.odata_auth_mode else "") or "api_key"
            token_url = (sb0.odata_token_url if sb0 else "") or os.environ.get("SAP_ODATA_TOKEN_URL", "")
            self.config_backend = ODataConfigBackend(
                ODataClient(
                    ODataConfig(
                        base_url=odata_url,
                        auth_mode=auth_mode,
                        api_key=os.environ.get("SAP_API_KEY", ""),
                        username=os.environ.get("SAP_ODATA_USER", ""),
                        password=os.environ.get("SAP_ODATA_PASSWORD", ""),
                        oauth_token_url=token_url,
                        oauth_client_id=os.environ.get("SAP_ODATA_CLIENT_ID", ""),
                        oauth_client_secret=os.environ.get("SAP_ODATA_CLIENT_SECRET", ""),
                        sap_client=default_client if auth_mode != "api_key" else "",
                        production_host_patterns=tuple(policy.production_host_patterns),
                    )
                ),
                sid=default_sid,
                sap_client=default_client,
                state_dir=policy.state_dir,
            )
        elif cfg_mode == "gui":
            self.config_backend = WindowsSapGuiBackend(policy)
        else:
            self.config_backend = MockConfigBackend(
                default_sid, default_client, sandboxes=all_sandboxes
            )

        if adt_backend is not None:
            self.adt_backend: AdtBackend = adt_backend
        elif adt_mode in ("http_adt", "live"):
            sb0 = policy.sandboxes[0] if policy.sandboxes else None
            adt_url = (sb0.adt_url if sb0 and sb0.adt_url else "") or os.environ.get("SAP_ADT_URL", "")
            if not adt_url:
                raise PolicyViolation(
                    "ADT_URL_MISSING",
                    "Real ADT backend requires sandboxes[].adt_url in policy.toml or SAP_ADT_URL in env.",
                )
            verify_ssl = os.environ.get("SAP_ADT_VERIFY_SSL", "true").lower() not in ("0", "false", "no")
            self.adt_backend = HttpAdtBackend(
                base_url=adt_url,
                client=sb0.client if sb0 else default_client,
                username=os.environ.get("SAP_ADT_USER", ""),
                password=os.environ.get("SAP_ADT_PASSWORD", ""),
                bearer_token=os.environ.get("SAP_ADT_BEARER_TOKEN", ""),
                verify_ssl=verify_ssl,
                production_host_patterns=tuple(policy.production_host_patterns),
            )
        else:
            self.adt_backend = MockAdtBackend(default_sid, default_client)

        self.llm_provider: LlmProvider | None = llm_provider
        if self.llm_provider is None and policy.llm_provider and policy.llm_provider.lower() != "none":
            self.llm_provider = build_llm_provider(
                policy.llm_provider, model=policy.llm_model or None
            )

        resolved_analyzer = video_analyzer
        if resolved_analyzer is None and self.llm_provider is not None:
            resolved_analyzer = LlmVideoAnalyzer(self.llm_provider)

        self.config_svc = ConfigService(policy, self.journal, self.audit, self.config_backend)
        self.code_svc = CodeService(policy, self.journal, self.audit, self.adt_backend)
        self.issue_svc = IssueToFixService(
            policy,
            self.journal,
            self.audit,
            self.config_backend,
            self.adt_backend,
            resolved_analyzer,
            llm_provider=self.llm_provider,
        )
        self.selected_sandbox: dict[str, str] | None = None
        self.lock = threading.RLock()

    def _active_run(self) -> dict[str, Any] | None:
        return self.journal.active_run()

    def _active_package(self, run: dict[str, Any] | None) -> ChangePackage | None:
        if not run:
            return None
        pkgs = discover_packages(self.policy.packages_dir)
        pkg = pkgs.get(run["package_id"])
        if not isinstance(pkg, ChangePackage) or pkg.sha256 != run["package_sha"]:
            raise PolicyViolation(
                "PACKAGE_CHANGED",
                f"Package {run['package_id']} changed on disk during run; halting.",
                halt=True,
            )
        self.approvals.require(pkg)
        return pkg

    def _halt(self, run: dict[str, Any] | None, reason: str) -> None:
        if run and run["status"] == "active":
            rid = run["run_id"]
            self.journal.patch_run(rid, status="halted", halted_reason=reason)
            self.audit.append(
                "halt",
                run_id=rid,
                package_id=run["package_id"],
                reason=reason,
            )

    def _require_sandbox(self) -> dict[str, str]:
        if not self.selected_sandbox:
            raise PolicyViolation("NO_SANDBOX_SELECTED", "Call sap_select_sandbox first.")
        return self.selected_sandbox

    def call(self, tool_name: str, **kwargs: Any) -> dict[str, Any]:
        fn = getattr(self, f"tool_{tool_name}", None)
        if fn is None:
            raise KeyError(f"Unknown tool: {tool_name}")
        with self.lock:
            try:
                return fn(**kwargs)
            except PolicyViolation as exc:
                run = self._active_run()
                if exc.halt:
                    self._halt(run, f"{exc.code}: {exc}")
                self.audit.append(
                    "refused",
                    run_id=run["run_id"] if run else None,
                    code=exc.code,
                    message=str(exc),
                )
                return {
                    "status": "refused",
                    "code": exc.code,
                    "message": str(exc),
                    "halted": bool(exc.halt and run),
                    "must_stop": exc.halt,
                }

    # --- System & Governance tools ---
    def tool_status(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "max_mode": self.policy.max_mode,
            "selected_sandbox": self.selected_sandbox,
            "approved_sandboxes": [f"{s.sid}/{s.client}" for s in self.policy.sandboxes],
            "config_backend": self.config_backend.health(),
            "adt_backend": self.adt_backend.health(),
            "active_run": self._active_run(),
            "unresolved_commands": len(self.journal.unresolved_commands()),
        }

    def tool_select_sandbox(self, sid: str, client: str) -> dict[str, Any]:
        entry = self.policy.check_sandbox(sid, client)
        self.config_backend.select_session(entry.sid, entry.client)
        if not self._adt_is_injected and isinstance(self.adt_backend, HttpAdtBackend) and entry.adt_url:
            verify_ssl = os.environ.get("SAP_ADT_VERIFY_SSL", "true").lower() not in ("0", "false", "no")
            self.adt_backend = HttpAdtBackend(
                base_url=entry.adt_url,
                client=entry.client,
                username=os.environ.get("SAP_ADT_USER", ""),
                password=os.environ.get("SAP_ADT_PASSWORD", ""),
                bearer_token=os.environ.get("SAP_ADT_BEARER_TOKEN", ""),
                verify_ssl=verify_ssl,
                production_host_patterns=tuple(self.policy.production_host_patterns),
            )
            self.code_svc.backend = self.adt_backend
            self.issue_svc.adt_backend = self.adt_backend
        self.selected_sandbox = {"sid": entry.sid, "client": entry.client, "adt_url": entry.adt_url}
        self.audit.append("select_sandbox", sid=entry.sid, client=entry.client)
        return {"status": "ok", "sandbox": self.selected_sandbox}

    def tool_list_packages(self) -> dict[str, Any]:
        items = []
        for pid, pkg in discover_packages(self.policy.packages_dir).items():
            if isinstance(pkg, str):
                items.append({"id": pid, "error": pkg})
                continue
            rec = self.approvals.get(pkg.id)
            if rec is None:
                state = "not_approved"
            elif rec.get("tampered"):
                state = "tampered"
            elif pkg.has_expired():
                state = "expired"
            elif rec["sha256"] != pkg.sha256:
                state = "changed_since_approval"
            else:
                state = "approved"
            items.append(
                {
                    "id": pkg.id,
                    "title": pkg.title,
                    "sandbox": f"{pkg.sid}/{pkg.client}",
                    "approval": state,
                    "sha256": pkg.sha256[:12],
                    "path": str(pkg.path),
                }
            )
        return {"status": "ok", "packages": items}

    def tool_get_package(self, package_id: str) -> dict[str, Any]:
        pkg = discover_packages(self.policy.packages_dir).get(package_id)
        if not isinstance(pkg, ChangePackage):
            raise PolicyViolation("PACKAGE_NOT_FOUND", f"No valid package '{package_id}'.")
        return {
            "status": "ok",
            "package": pkg.summary(),
            "approval": self.approvals.get(package_id),
        }

    def tool_propose_package(self, filename: str, toml_text: str) -> dict[str, Any]:
        stem = filename[:-5] if filename.endswith(".toml") else filename
        validate_safe_name(stem)
        target = self.policy.packages_dir / "proposed" / f"{stem}.toml"
        os.makedirs(target.parent, exist_ok=True)
        if target.exists():
            raise PolicyViolation("PACKAGE_EXISTS", f"Proposal {target.name} already exists; use a new name.")
        with target.open("w", encoding="utf-8") as fh:
            fh.write(toml_text)
        try:
            pkg = ChangePackage.load(target)
        except Exception as exc:
            target.unlink(missing_ok=True)
            return {"status": "invalid", "error": f"{exc}"}
        self.audit.append(
            "package_proposed",
            package_id=pkg.id,
            sha256=pkg.sha256,
            path=str(target),
        )
        return {
            "status": "ok",
            "package": pkg.summary(),
            "next_step": f"Human must review and run: sapcc approve {target}",
        }

    def tool_begin_run(self, package_id: str) -> dict[str, Any]:
        self.policy.require_mode("change")
        sb = self._require_sandbox()
        if self._active_run():
            raise PolicyViolation("RUN_ACTIVE", f"Run {self._active_run()['run_id']} is still open.")
        pkg = discover_packages(self.policy.packages_dir).get(package_id)
        if not isinstance(pkg, ChangePackage):
            raise PolicyViolation("PACKAGE_NOT_FOUND", f"No valid package '{package_id}'.")
        approval = self.approvals.require(pkg)
        if (pkg.sid, pkg.client) != (sb["sid"], sb["client"]):
            raise PolicyViolation(
                "SANDBOX_MISMATCH",
                f"Package targets {pkg.sid}/{pkg.client}, but selected sandbox is {sb['sid']}/{sb['client']}.",
            )
        self.policy.check_sandbox(pkg.sid, pkg.client)
        for tc in pkg.transactions:
            self.policy.check_transaction(tc, pkg.transactions)
        for obj in pkg.code_objects:
            self.policy.check_abap_object_name(obj.object_type, obj.object_name)

        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:6]
        self.journal.open_run(
            run_id=run_id,
            package_id=pkg.id,
            package_sha=pkg.sha256,
            sid=pkg.sid,
            client=pkg.client,
        )
        self.audit.append(
            "run_started",
            run_id=run_id,
            package_id=pkg.id,
            sha256=pkg.sha256,
            approved_by=approval["approved_by"],
            approved_at=approval["approved_at"],
            customizing_transport=pkg.customizing_transport,
            workbench_transport=pkg.workbench_transport,
        )
        self.journal.add_checkpoint(run_id, "start", "Run started", {"sandbox": sb})
        return {"status": "ok", "run_id": run_id, "package": pkg.summary()}

    def tool_checkpoint(self, label: str, note: str = "", completed: list[str] | None = None) -> dict[str, Any]:
        run = self._active_run()
        if not run:
            raise PolicyViolation("NO_ACTIVE_RUN", "Checkpoints require an active run.")
        cp_id = self.journal.add_checkpoint(run["run_id"], label, note, {"completed": completed or []})
        self.audit.append("checkpoint", run_id=run["run_id"], label=label, note=note, completed=completed or [])
        return {"status": "ok", "checkpoint_id": cp_id}

    def tool_end_run(self, outcome: str = "completed", summary: str = "") -> dict[str, Any]:
        run = self._active_run()
        if not run:
            raise PolicyViolation("NO_ACTIVE_RUN", "No active run to close.")
        valid_outcomes = {"completed", "abandoned"}
        if outcome not in valid_outcomes:
            raise PolicyViolation("BAD_OUTCOME", "outcome must be 'completed' or 'abandoned'.")
        if outcome == "completed" and run["status"] == "halted":
            raise PolicyViolation("RUN_HALTED", "Halted runs cannot be completed; abandon or clear-halt first.")
        self.journal.patch_run(run["run_id"], status=outcome, ended_at=utcnow_iso(), summary=summary)
        self.audit.append(
            "run_ended",
            run_id=run["run_id"],
            package_id=run["package_id"],
            outcome=outcome,
            summary=summary,
            dirty=bool(run["dirty"]),
        )
        return {"status": "ok", "run_id": run["run_id"], "outcome": outcome}

    def tool_generate_record(self, run_id: str) -> dict[str, Any]:
        run = self.journal.run(run_id)
        if not run:
            raise PolicyViolation("RUN_NOT_FOUND", f"Unknown run_id '{run_id}'.")
        pkg = discover_packages(self.policy.packages_dir).get(run["package_id"])
        md = build_delivery_record(
            run,
            pkg if isinstance(pkg, ChangePackage) else None,
            self.audit.entries(run_id),
            self.journal.checkpoints(run_id),
            self.journal.verifications(run_id),
            self.journal.code_gates(run_id),
        )
        out_path = self.policy.state_dir / "records" / f"{run_id}.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        return {"status": "ok", "path": str(out_path), "markdown": md}

    # --- Config tools ---
    def tool_cfg_list_sessions(self) -> dict[str, Any]:
        return self.config_svc.list_sessions()

    def tool_cfg_read_screen(self, window: str = "wnd[0]") -> dict[str, Any]:
        self._require_sandbox()
        return self.config_svc.read_screen(window)

    def tool_cfg_start_transaction(self, tcode: str) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.config_svc.start_transaction(tcode, run, self._active_package(run))

    def tool_cfg_apply_batch(self, steps: list[dict[str, Any]], change_id: str | None = None) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.config_svc.apply_batch(steps, run, self._active_package(run), change_id=change_id)

    def tool_cfg_apply_api(
        self,
        api_target: str,
        key: str,
        fields: dict[str, str],
        checkboxes: dict[str, bool] | None = None,
        change_id: str | None = None,
    ) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.config_svc.apply_api(
            api_target, key, fields, checkboxes or {}, run, self._active_package(run), change_id=change_id
        )

    def tool_cfg_assign_transport(self) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.config_svc.assign_transport(run, self._active_package(run))

    def tool_cfg_verify(
        self,
        expectations: list[dict[str, Any]],
        label: str = "config_verification",
        api_target: str | None = None,
        key: str | None = None,
    ) -> dict[str, Any]:
        self._require_sandbox()
        return self.config_svc.verify(
            expectations, self._active_run(), label=label, api_target=api_target, key=key
        )

    def tool_cfg_diagnose(self) -> dict[str, Any]:
        self._require_sandbox()
        return self.config_svc.diagnose()

    def tool_cfg_recover(self) -> dict[str, Any]:
        return self.config_svc.recover(self._active_run())

    # --- Code / ADT tools ---
    def tool_code_search(self, query: str, object_type: str | None = None) -> dict[str, Any]:
        self._require_sandbox()
        return self.code_svc.search(query, object_type)

    def tool_code_read(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.code_svc.read(object_type, object_name)

    def tool_code_diff(self, object_type: str, object_name: str, proposed_source: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.code_svc.diff(object_type, object_name, proposed_source, self._active_run())

    def tool_code_create(
        self, object_type: str, object_name: str, source: str, description: str = ""
    ) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.code_svc.create(
            object_type, object_name, source, run, self._active_package(run), description=description
        )

    def tool_code_edit(self, object_type: str, object_name: str, source: str) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.code_svc.edit(object_type, object_name, source, run, self._active_package(run))

    def tool_code_syntax_check(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.code_svc.syntax_check(object_type, object_name, self._active_run())

    def tool_code_run_atc(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.code_svc.run_atc(object_type, object_name, run, self._active_package(run))

    def tool_code_run_unit_tests(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.code_svc.run_unit_tests(object_type, object_name, self._active_run())

    def tool_code_activate(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.code_svc.activate(object_type, object_name, run, self._active_package(run))

    def tool_code_delete(self, object_type: str, object_name: str) -> dict[str, Any]:
        self._require_sandbox()
        run = self._active_run()
        return self.code_svc.delete(object_type, object_name, run, self._active_package(run))

    # --- Issue-to-Fix tools (production screen recording -> sandbox fix) ---
    def tool_issue_analyze_recording(self, recording_path: str, transcript: str | None = None) -> dict[str, Any]:
        return self.issue_svc.analyze_recording(recording_path, transcript=transcript)

    def tool_issue_propose_master_data(
        self, issue_id: str, sandbox_sid: str, sandbox_client: str, customizing_transport: str
    ) -> dict[str, Any]:
        return self.issue_svc.propose_master_data_package(
            issue_id, sandbox_sid, sandbox_client, customizing_transport
        )

    def tool_issue_reproduce(self, issue_id: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.issue_svc.reproduce_in_sandbox(issue_id)

    def tool_issue_root_cause(self, issue_id: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.issue_svc.root_cause_and_check_conflicts(issue_id)

    def tool_issue_verify_regression(self, issue_id: str) -> dict[str, Any]:
        self._require_sandbox()
        return self.issue_svc.verify_regression(issue_id, self._active_run())

    def tool_issue_fix_report(
        self, issue_id: str, customizing_transport: str = "", workbench_transport: str = ""
    ) -> dict[str, Any]:
        return self.issue_svc.generate_fix_report(
            issue_id, customizing_transport=customizing_transport, workbench_transport=workbench_transport
        )

    # --- Request-to-Build & Unified Work-Item tools (work_type = "build" | "fix") ---
    def tool_req_intake(
        self,
        title: str,
        requirement_text: str,
        spec_path: str | None = None,
        recording_path: str | None = None,
    ) -> dict[str, Any]:
        return self.issue_svc.intake_request(
            title, requirement_text, spec_path=spec_path, recording_path=recording_path
        )

    def tool_req_fit_gap(self, work_id: str) -> dict[str, Any]:
        return self.issue_svc.fit_gap_analysis(work_id)

    def tool_work_deliver_report(
        self, work_id: str, customizing_transport: str = "", workbench_transport: str = ""
    ) -> dict[str, Any]:
        return self.issue_svc.generate_fix_report(
            work_id, customizing_transport=customizing_transport, workbench_transport=workbench_transport
        )

    # --- Real OData Master-Data Replication & TabPFN ML tools ---
    def tool_odata_replicate_master_data(
        self, entities: list[str] | None = None, top: int = 5
    ) -> dict[str, Any]:
        if isinstance(self.config_backend, ODataConfigBackend):
            client = self.config_backend.client
        else:
            client = ODataClient(
                ODataConfig(
                    base_url=os.environ.get("SAP_ODATA_BASE_URL", DEFAULT_HUB_BASE_URL),
                    auth_mode="api_key",
                    api_key=os.environ.get("SAP_API_KEY", ""),
                    production_host_patterns=tuple(self.policy.production_host_patterns),
                )
            )
        result = replicate_hub_master_data(
            client,
            output_dir=self.policy.state_dir / "replicated",
            entities=entities,
            top=int(top),
        )
        self.audit.append(
            "odata_replicate_master_data",
            dataset_id=result.get("dataset_id"),
            record_counts=result.get("record_counts"),
            pii_redactions=result.get("pii_redactions"),
        )
        return result

    def tool_ml_screen_master_data(
        self, dataset_path: str, anomaly_threshold: float = 0.6
    ) -> dict[str, Any]:
        res = screen_master_data(dataset_path, anomaly_threshold=float(anomaly_threshold))
        self.audit.append(
            "ml_screen_master_data",
            dataset_path=dataset_path,
            total_records=res["total_records"],
            flagged_count=res["flagged_count"],
        )
        return res

    def tool_ml_triage(
        self,
        title: str,
        description: str,
        module: str = "FI",
        priority: str = "medium",
        history_csv: str | None = None,
    ) -> dict[str, Any]:
        res = triage_work_item(
            title,
            description,
            module=module,
            priority=priority,
            history_csv=history_csv,
        )
        self.audit.append(
            "ml_triage",
            predicted_type=res["prediction"]["work_type"],
            predicted_area=res["prediction"]["area"],
        )
        return res
