"""Tests for Issue-to-Fix pipeline: recording analysis, PII redaction, sandbox repro, fix report."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from sap_cc_agent.core.packages import ChangePackage
from sap_cc_agent.core.policy import Policy, SandboxEntry
from sap_cc_agent.orchestrator import SapOrchestrator


def _make_orch(tmp_path: Path) -> SapOrchestrator:
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "signing.key",
        packages_dir=tmp_path / "packages",
        max_mode="change",
        sandboxes=[SandboxEntry(sid="S4S", client="100", role="sandbox")],
        navigate_allowlist=["OBB8", "SE16"],
    )
    orch = SapOrchestrator(pol, signing_key=secrets.token_bytes(32))
    orch.call("select_sandbox", sid="S4S", client="100")
    return orch


def test_issue_to_fix_full_pipeline_with_pii_redaction_and_repro_gate(tmp_path: Path):
    orch = _make_orch(tmp_path)

    # 1. Analyze production recording -> PII redacted before anything uses it
    analyzed = orch.call("issue_analyze_recording", recording_path="/tmp/prod_invoice_bug.mp4")
    assert analyzed["status"] == "ok"
    issue_id = analyzed["issue_id"]
    serialized = json.dumps(analyzed)
    for secret in ("jane.doe@acmecorp.com", "DE89370400440532013000", "123-45-6789", "555-234-5678", "Acme Corp"):
        assert secret not in serialized
    assert analyzed["redaction_summary"]["email"] >= 1
    assert analyzed["redaction_summary"]["iban"] >= 1

    # Production SID refused when proposing master-data replication
    prod_refused = orch.call(
        "issue_propose_master_data",
        issue_id=issue_id,
        sandbox_sid="PRD",
        sandbox_client="100",
        customizing_transport="S4SK900101",
    )
    assert prod_refused["status"] == "refused"
    assert prod_refused["code"] == "PRODUCTION_SID"

    # 2. Attempting to reproduce BEFORE masked master data exists stops and lists missing prerequisites
    blocked_repro = orch.call("issue_reproduce", issue_id=issue_id)
    assert blocked_repro["reproduced"] is False
    assert blocked_repro["must_stop"] is True
    assert blocked_repro["missing_prerequisites"]

    # 3. Propose, approve, and apply masked master data in sandbox
    md_prop = orch.call(
        "issue_propose_master_data",
        issue_id=issue_id,
        sandbox_sid="S4S",
        sandbox_client="100",
        customizing_transport="S4SK900101",
    )
    assert md_prop["status"] == "ok"
    md_pkg = ChangePackage.load(Path(md_prop["path"]))
    orch.approvals.approve(md_pkg)
    orch.call("begin_run", package_id=md_pkg.id)
    c0 = md_pkg.config_changes[0]
    assert orch.call("cfg_apply_api", api_target=c0.api_target, key=c0.key, fields=c0.fields, change_id=c0.id)["status"] == "ok"
    orch.call("end_run", outcome="completed")

    # 4. Reproduce in sandbox -> succeeds
    repro = orch.call("issue_reproduce", issue_id=issue_id)
    assert repro["reproduced"] is True

    # 5. Root cause & conflicts
    rc = orch.call("issue_root_cause", issue_id=issue_id)
    assert rc["root_cause"]["classification"] == "config+code"
    assert len(rc["conflicts"]) >= 1

    # 6. Regression fails before fix, passes after fix
    assert orch.call("issue_verify_regression", issue_id=issue_id)["regression_passed"] is False

    # Simulate applying config + active code fix in sandbox
    orch.config_backend.tables["OBB8"]["Z045"] = {"V_T052-ZTERM": "Z045", "V_T052-ZTAG1": "45"}
    orch.adt_backend.create_object("CLAS", "ZCL_PAYMENT_HELPER", "ZDEV", "Helper", "CLASS zcl_payment_helper.\nENDCLASS.", "S4SK900201")
    orch.adt_backend.activate_object("CLAS", "ZCL_PAYMENT_HELPER")
    assert orch.call("issue_verify_regression", issue_id=issue_id)["regression_passed"] is True

    # 7. Generate Fix Report
    report = orch.call(
        "issue_fix_report",
        issue_id=issue_id,
        customizing_transport="S4SK900101",
        workbench_transport="S4SK900201",
    )
    assert report["status"] == "ok"
    assert "Conflicts Detected" in report["markdown"]
    assert "Approvals Required" in report["markdown"]
    assert "never released" in report["markdown"]
    assert orch.audit.verify()[0] is True


def test_request_to_build_unified_pipeline(tmp_path: Path):
    orch = _make_orch(tmp_path)

    intake = orch.call(
        "req_intake",
        title="Net 60 payment term with CDS reporting extension",
        requirement_text="Add Z060 Net 60 in OBB8 and expose via CDS ZI_PAYMENT_TERM_EXT. Contact bob@corp.com.",
    )
    assert intake["status"] == "ok"
    assert intake["work_type"] == "build"
    assert "bob@corp.com" not in json.dumps(intake)
    wid = intake["work_id"]

    fg = orch.call("req_fit_gap", work_id=wid)
    assert fg["status"] == "ok"
    approaches = {d["approach"] for d in fg["fit_gap"]["decisions"]}
    assert "standard_config" in approaches
    assert "extension" in approaches

    # Replicate masked customer master data
    md = orch.call(
        "issue_propose_master_data",
        issue_id=wid,
        sandbox_sid="S4S",
        sandbox_client="100",
        customizing_transport="S4SK900101",
    )
    md_pkg = ChangePackage.load(Path(md["path"]))
    orch.approvals.approve(md_pkg)
    orch.call("begin_run", package_id=md_pkg.id)
    c0 = md_pkg.config_changes[0]
    assert orch.call("cfg_apply_api", api_target=c0.api_target, key=c0.key, fields=c0.fields, change_id=c0.id)["status"] == "ok"
    orch.call("end_run", outcome="completed")

    # Apply config + active CDS extension in sandbox
    orch.config_backend.tables["OBB8"]["Z060"] = {"V_T052-ZTERM": "Z060", "V_T052-ZTAG1": "60"}
    orch.adt_backend.create_object(
        "DDLS",
        "ZI_PAYMENT_TERM_EXT",
        "ZDEV",
        "Payment Term CDS",
        "define view entity ZI_PAYMENT_TERM_EXT as select from t052 { key zterm }",
        "S4SK900201",
    )
    orch.adt_backend.activate_object("DDLS", "ZI_PAYMENT_TERM_EXT")

    ver = orch.call("issue_verify_regression", issue_id=wid)
    assert ver["regression_passed"] is True

    rep = orch.call(
        "work_deliver_report",
        work_id=wid,
        customizing_transport="S4SK900101",
        workbench_transport="S4SK900201",
    )
    assert rep["work_type"] == "build"
    assert "Request-to-Build Delivery Report" in rep["markdown"]
    assert "Functional & Technical Specification" in rep["markdown"]
    assert "Conflicts Detected" in rep["markdown"]
    assert orch.audit.verify()[0] is True
