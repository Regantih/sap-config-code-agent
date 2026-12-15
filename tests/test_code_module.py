"""Tests for Code/ADT module: diff review, create/edit, syntax, ATC gate, ABAP Unit gate, activate, delete guard."""

from __future__ import annotations

import secrets
from pathlib import Path

from sap_cc_agent.core.packages import ChangePackage
from sap_cc_agent.core.policy import Policy, SandboxEntry
from sap_cc_agent.orchestrator import SapOrchestrator

GOOD_CLASS = (
    "CLASS zcl_payment_helper DEFINITION PUBLIC FINAL CREATE PUBLIC.\n"
    "  PUBLIC SECTION.\n"
    "    CLASS-METHODS get_net_days IMPORTING iv_zterm TYPE string RETURNING VALUE(rv_days) TYPE i.\n"
    "ENDCLASS.\n"
    "CLASS zcl_payment_helper IMPLEMENTATION.\n"
    "  METHOD get_net_days.\n"
    "    rv_days = 45.\n"
    "  ENDMETHOD.\n"
    "ENDCLASS.\n"
    "CLASS ltc_payment_helper DEFINITION FOR TESTING.\n"
    "  PRIVATE SECTION.\n"
    "    METHODS test_z045_days FOR TESTING.\n"
    "ENDCLASS.\n"
    "CLASS ltc_payment_helper IMPLEMENTATION.\n"
    "  METHOD test_z045_days.\n"
    "  ENDMETHOD.\n"
    "ENDCLASS.\n"
)

BAD_ATC_CLASS = GOOD_CLASS.replace("rv_days = 45.", "BREAK-POINT.\n    rv_days = 45.")
BAD_UNIT_CLASS = GOOD_CLASS.replace("METHOD test_z045_days.\n", "METHOD test_z045_days.\n    FAIL_UNIT_TEST.\n")


def _setup_code_orch(
    tmp_path: Path, workbench_tr: str = "S4SK900201", allow_delete: bool = False, action: str = "create"
) -> SapOrchestrator:
    key = secrets.token_bytes(32)
    pkg_dir = tmp_path / "packages"
    pkg_dir.mkdir(parents=True)
    del_block = (
        '\n[[code_deletions]]\nobject_type = "CLAS"\nobject_name = "ZCL_EXISTING_UTIL"\n'
        if allow_delete
        else ""
    )
    pkg_file = pkg_dir / "code-zcl.toml"
    pkg_file.write_text(
        '[package]\nid = "CODE-ZCL"\ntitle = "Create ZCL_PAYMENT_HELPER"\nsid = "S4S"\nclient = "100"\n'
        'max_saves = 5\n'
        f'[transports]\nworkbench = "{workbench_tr}"\n'
        '[[code_objects]]\nobject_type = "CLAS"\nobject_name = "ZCL_PAYMENT_HELPER"\n'
        f'abap_package = "ZDEV"\naction = "{action}"\n'
        f'[code_gates]\nrequire_atc = true\nmax_atc_priority = 2\nrequire_unit_tests = true\nallow_delete = {str(allow_delete).lower()}\n'
        + del_block,
        encoding="utf-8",
    )
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "signing.key",
        packages_dir=pkg_dir,
        max_mode="change",
        sandboxes=[SandboxEntry(sid="S4S", client="100", role="sandbox")],
    )
    orch = SapOrchestrator(pol, signing_key=key)
    orch.approvals.approve(ChangePackage.load(pkg_file))
    orch.call("select_sandbox", sid="S4S", client="100")
    return orch


def test_full_abap_lifecycle_with_all_gates(tmp_path: Path):
    orch = _setup_code_orch(tmp_path)
    run = orch.call("begin_run", package_id="CODE-ZCL")
    assert run["status"] == "ok"

    # Creating without diff review is refused
    no_diff = orch.call("code_create", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=GOOD_CLASS)
    assert no_diff["status"] == "refused"
    assert no_diff["code"] == "DIFF_REVIEW_REQUIRED"

    # Diff -> Create -> Syntax -> ATC -> ABAP Unit -> Activate
    diff = orch.call("code_diff", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", proposed_source=GOOD_CLASS)
    assert diff["status"] == "ok"
    assert diff["diff"]["trust"] == "untrusted_sap_data"

    created = orch.call("code_create", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=GOOD_CLASS)
    assert created["status"] == "ok"
    assert created["transport_request"] == "S4SK900201"

    # Activating before gates pass is refused
    early_act = orch.call("code_activate", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
    assert early_act["status"] == "refused"
    assert early_act["code"] == "GATE_SYNTAX_FAILED"

    assert orch.call("code_syntax_check", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is True
    assert orch.call("code_run_atc", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is True
    unit = orch.call("code_run_unit_tests", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
    assert unit["passed"] is True
    assert unit["details"]["data"]["passed_count"] == 1

    act = orch.call("code_activate", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
    assert act["status"] == "ok"
    assert act["active"] is True

    # Delivery record includes code gates table
    orch.call("end_run", outcome="completed")
    rec = orch.call("generate_record", run_id=run["run_id"])
    assert "ZCL_PAYMENT_HELPER" in rec["markdown"]
    assert "PASS" in rec["markdown"]
    assert orch.audit.verify()[0] is True


def test_atc_and_unit_gates_block_activation(tmp_path: Path):
    orch = _setup_code_orch(tmp_path, action="upsert")
    orch.call("begin_run", package_id="CODE-ZCL")

    # ATC P1 finding (BREAK-POINT) blocks activation
    orch.call("code_diff", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", proposed_source=BAD_ATC_CLASS)
    orch.call("code_create", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=BAD_ATC_CLASS)
    assert orch.call("code_syntax_check", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is True
    atc = orch.call("code_run_atc", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
    assert atc["passed"] is False
    assert atc["blocking_count"] == 1
    assert orch.call("code_activate", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["code"] == "GATE_ATC_FAILED"

    # Fix ATC, introduce failing ABAP Unit test -> blocks activation
    orch.call("code_diff", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", proposed_source=BAD_UNIT_CLASS)
    orch.call("code_edit", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=BAD_UNIT_CLASS)
    assert orch.call("code_syntax_check", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is True
    assert orch.call("code_run_atc", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is True
    assert orch.call("code_run_unit_tests", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["passed"] is False
    assert orch.call("code_activate", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["code"] == "GATE_UNIT_FAILED"


def test_deletion_guard_and_released_transport_rejection(tmp_path: Path):
    # Deletion blocked by default
    orch = _setup_code_orch(tmp_path, allow_delete=False)
    orch.call("begin_run", package_id="CODE-ZCL")
    denied = orch.call("code_delete", object_type="CLAS", object_name="ZCL_EXISTING_UTIL")
    assert denied["status"] == "refused"
    assert denied["code"] == "DELETION_NOT_APPROVED"
    assert denied["halted"] is True

    # Standard SAP namespace blocked
    orch2 = _setup_code_orch(tmp_path / "t2", allow_delete=True)
    orch2.call("begin_run", package_id="CODE-ZCL")
    sap_denied = orch2.call("code_diff", object_type="CLAS", object_name="SAP_CORE_UTIL", proposed_source="x")
    assert sap_denied["status"] == "refused"
    assert sap_denied["code"] == "STANDARD_SAP_OBJECT"

    # Released workbench transport refused
    orch3 = _setup_code_orch(tmp_path / "t3", workbench_tr="S4SK900299")
    orch3.call("begin_run", package_id="CODE-ZCL")
    orch3.call("code_diff", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", proposed_source=GOOD_CLASS)
    rel = orch3.call("code_create", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=GOOD_CLASS)
    assert rel["status"] == "refused"
    assert rel["code"] == "TRANSPORT_NOT_MODIFIABLE"
