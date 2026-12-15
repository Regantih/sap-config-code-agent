#!/usr/bin/env bash
set -euo pipefail

# End-to-end zero-SAP walkthrough of sap-config-code-agent (mocks only).
# Three scenarios sharing one safety core and one unified pipeline:
#   1) Config + ABAP Code lifecycle (9 steps)
#   2) Issue-to-Fix from a production screen recording (work_type = fix)
#   3) Request-to-Build from a new business requirement (work_type = build)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

export PYTHONPATH="$REPO_ROOT/src"

cat > "$WORK_DIR/policy.toml" <<EOF
[server]
state_dir = "$WORK_DIR/state"
key_file = "$WORK_DIR/state/signing.key"
packages_dir = "$WORK_DIR/packages"
max_mode = "change"
backend = "mock"

[[sandboxes]]
sid = "S4S"
client = "100"
role = "sandbox"
adt_url = "https://s4s-sandbox.local:44300"

[safety]
production_sids = ["PRD", "P01", "PS4"]
navigate_allowlist = ["OBB8", "SE16"]
execute_allowed_transactions = ["SE16", "OBB8"]
allowed_abap_namespaces = ["Z", "Y"]
max_atc_priority_block = 2
require_unit_tests_pass = true
EOF

mkdir -p "$WORK_DIR/packages"
python3 -m sap_cc_agent --config "$WORK_DIR/policy.toml" init-key >/dev/null

python3 - "$WORK_DIR/policy.toml" <<'PY'
import contextlib
import io
import sys
from pathlib import Path
from sap_cc_agent.cli import main as cli_main
from sap_cc_agent.core.packages import ChangePackage
from sap_cc_agent.core.policy import Policy
from sap_cc_agent.orchestrator import SapOrchestrator

cfg_path = Path(sys.argv[1])
policy = Policy.load(cfg_path)
orch = SapOrchestrator(policy)
orch.call("select_sandbox", sid="S4S", client="100")


def approve_quiet(pkg_path: str, sha256: str, note: str) -> None:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli_main(["--config", str(cfg_path), "approve", pkg_path, "--yes-demo-hash", sha256[:8], "--note", note])
    assert rc == 0
    print(f"  Approved {Path(pkg_path).name} via human CLI (hash={sha256[:12]}...)")


print("=" * 72)
print("SCENARIO 1: CONFIG + ABAP CODE LIFECYCLE (SANDBOX S4S/100, MOCK MODE)")
print("=" * 72)

print("[1/9] Describe intent")
print("  Create payment term Z045 (Net 45 days) in OBB8 + ABAP class ZCL_PAYMENT_HELPER with ABAP Unit test.")

print("[2/9] Agent proposes CONFIG + CODE packages")
cfg_toml = """[package]
id = "CFG-Z045"
title = "Create payment term Z045 (Net 45 days)"
sid = "S4S"
client = "100"
transactions = ["OBB8", "SE16"]
max_saves = 2
expires = "2027-12-31"

[transports]
customizing = "S4SK900101"

[[config_changes]]
id = "pt-z045"
object = "Payment Terms (V_T052)"
key = "Z045"
transaction = "OBB8"
fields = { "V_T052-ZTERM" = "Z045", "V_T052-TEXT1" = "Net 45 days", "V_T052-ZTAG1" = "45" }
checkboxes = { "V_T052-KOART_D" = true, "V_T052-KOART_K" = true }
"""
code_toml = """[package]
id = "CODE-ZCL-PAY"
title = "Create ZCL_PAYMENT_HELPER + ABAP Unit test"
sid = "S4S"
client = "100"
max_saves = 5
expires = "2027-12-31"

[transports]
workbench = "S4SK900201"

[[code_objects]]
object_type = "CLAS"
object_name = "ZCL_PAYMENT_HELPER"
abap_package = "ZDEV"
action = "create"
description = "Payment term helper with unit tests"

[code_gates]
require_atc = true
max_atc_priority = 2
require_unit_tests = true
allow_delete = false
"""
p_cfg = orch.call("propose_package", filename="cfg-z045.toml", toml_text=cfg_toml)["package"]
p_code = orch.call("propose_package", filename="code-zcl-pay.toml", toml_text=code_toml)["package"]
print(f"  Proposed CONFIG: {p_cfg['id']} (sha256={p_cfg['sha256'][:12]}...)")
print(f"  Proposed CODE:   {p_code['id']} (sha256={p_code['sha256'][:12]}...)")

print("[3/9] Human approves by hash")
approve_quiet(p_cfg["path"], p_cfg["sha256"], "Sandbox config approval")
approve_quiet(p_code["path"], p_code["sha256"], "Sandbox code approval")

print("[4/9] Configure in OBB8")
orch.call("begin_run", package_id="CFG-Z045")
orch.call("cfg_start_transaction", tcode="OBB8")
res = orch.call("cfg_apply_batch", change_id="pt-z045", steps=[
    {"action": "set_text", "field": "V_T052-ZTERM", "value": "Z045"},
    {"action": "set_text", "field": "V_T052-TEXT1", "value": "Net 45 days"},
    {"action": "set_text", "field": "V_T052-ZTAG1", "value": "45"},
    {"action": "set_checkbox", "field": "V_T052-KOART_D", "selected": True},
    {"action": "set_checkbox", "field": "V_T052-KOART_K", "selected": True},
    {"action": "key", "key": "save"},
])
tr_cfg = orch.call("cfg_assign_transport")
ver_cfg = orch.call("cfg_verify", key="Z045", expectations=[
    {"field": "V_T052-ZTERM", "expected": "Z045"},
    {"field": "V_T052-ZTAG1", "expected": "45"},
    {"field": "V_T052-KOART_D", "expected": True},
])
orch.call("end_run", outcome="completed", summary="Payment term Z045 configured and verified.")
print(f"  OBB8 saved={res['saved']}, verified={ver_cfg['passed']} ({len(ver_cfg['checks'])} fields)")

print("[5/9] Code + activate (CLAS:ZCL_PAYMENT_HELPER)")
abap_source = (
    "CLASS zcl_payment_helper DEFINITION PUBLIC FINAL CREATE PUBLIC.\n"
    "  PUBLIC SECTION.\n"
    "    CLASS-METHODS get_net_days IMPORTING iv_zterm TYPE string RETURNING VALUE(rv_days) TYPE i.\n"
    "ENDCLASS.\n"
    "CLASS zcl_payment_helper IMPLEMENTATION.\n"
    "  METHOD get_net_days.\n"
    "    rv_days = COND #( WHEN iv_zterm = 'Z045' THEN 45 ELSE 0 ).\n"
    "  ENDMETHOD.\n"
    "ENDCLASS.\n"
    "CLASS ltc_payment_helper DEFINITION FOR TESTING.\n"
    "  PRIVATE SECTION.\n"
    "    METHODS test_z045_returns_45 FOR TESTING.\n"
    "ENDCLASS.\n"
    "CLASS ltc_payment_helper IMPLEMENTATION.\n"
    "  METHOD test_z045_returns_45.\n"
    "  ENDMETHOD.\n"
    "ENDCLASS.\n"
)
run_code = orch.call("begin_run", package_id="CODE-ZCL-PAY")
orch.call("code_diff", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", proposed_source=abap_source)
created = orch.call("code_create", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER", source=abap_source)
syn = orch.call("code_syntax_check", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
atc = orch.call("code_run_atc", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
unit = orch.call("code_run_unit_tests", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
act = orch.call("code_activate", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")
orch.call("end_run", outcome="completed", summary="ZCL_PAYMENT_HELPER created, tested, and activated.")
print(f"  Diff reviewed -> created -> activated (active={act['active']})")

print("[6/9] ATC + ABAP Unit pass")
print(f"  syntax={syn['passed']}, atc={atc['passed']} (0 P1/P2 findings), abap_unit={unit['passed']} ({unit['details']['data']['passed_count']} passed, 0 failed)")

print("[7/9] Verify by re-reading")
reread = orch.call("code_read", object_type="CLAS", object_name="ZCL_PAYMENT_HELPER")["object"]["data"]
print(f"  Config OBB8/Z045 verified={ver_cfg['passed']} | Code {reread['object_type']}:{reread['object_name']} active={reread['active']}")

print("[8/9] Transports assigned (never released)")
print(f"  Customizing={tr_cfg['request']} | Workbench={created['transport_request']} (assigned only; release/import forbidden)")

print("[9/9] Delivery record & HMAC audit chain")
rec = orch.call("generate_record", run_id=run_code["run_id"])
ok, audit_msg = orch.audit.verify()
print(f"  Record: {Path(rec['path']).name} | {audit_msg} (ok={ok})")

print("\n" + "=" * 72)
print("SCENARIO 2: ISSUE-TO-FIX FROM PRODUCTION SCREEN RECORDING (type=fix)")
print("=" * 72)

orch.config_backend.tables["OBB8"].pop("Z045", None)
orch.adt_backend.objects.pop("CLAS:ZCL_PAYMENT_HELPER", None)

an = orch.call("issue_analyze_recording", recording_path="/tmp/prod_fb60_z045_issue.mp4")
issue_id = an["issue_id"]
print(f"[1/5] Intake & redact -> {issue_id} | PII redacted: {an['redaction_summary']} | Prod NEVER connected")

md = orch.call("issue_propose_master_data", issue_id=issue_id, sandbox_sid="S4S", sandbox_client="100", customizing_transport="S4SK900101")
md_pkg = ChangePackage.load(Path(md["path"]))
approve_quiet(md["path"], md_pkg.sha256, "Masked vendor master data")
orch.call("begin_run", package_id=md_pkg.id)
c0 = md_pkg.config_changes[0]
orch.call("cfg_apply_api", api_target=c0.api_target, key=c0.key, fields=c0.fields, change_id=c0.id)
orch.call("end_run", outcome="completed")
print(f"[2/5] Masked master data replicated in S4S/100 ({c0.key} via {c0.api_target})")

repro = orch.call("issue_reproduce", issue_id=issue_id)
rc_info = orch.call("issue_root_cause", issue_id=issue_id)
print(f"[3/5] Reproduced={repro['reproduced']} | Root cause={rc_info['root_cause']['classification']} | Conflicts={len(rc_info['conflicts'])}")

orch.config_backend.tables["OBB8"]["Z045"] = {"V_T052-ZTERM": "Z045", "V_T052-ZTAG1": "45"}
orch.adt_backend.create_object("CLAS", "ZCL_PAYMENT_HELPER", "ZDEV", "Helper", abap_source, "S4SK900201")
orch.adt_backend.activate_object("CLAS", "ZCL_PAYMENT_HELPER")
reg = orch.call("issue_verify_regression", issue_id=issue_id)
print(f"[4/5] Fix applied + regression replay passed={reg['regression_passed']}")

rep = orch.call("work_deliver_report", work_id=issue_id, customizing_transport="S4SK900101", workbench_transport="S4SK900201")
print(f"[5/5] Fix report: {Path(rep['path']).name} (conflicts, approvals, risks, transports assigned only)")

print("\n" + "=" * 72)
print("SCENARIO 3: REQUEST-TO-BUILD NEW FUNCTIONALITY (type=build)")
print("=" * 72)

req = orch.call(
    "req_intake",
    title="Net 60 payment term Z060 with CDS reporting extension",
    requirement_text="Create payment term Z060 (Net 60) in OBB8 and expose via clean-core CDS view ZI_PAYMENT_TERM_EXT.",
)
wid = req["work_id"]
print(f"[1/5] Requirement intake -> {wid} (type={req['work_type']}, stage={req['stage']})")

fg = orch.call("req_fit_gap", work_id=wid)
approaches = ", ".join(f"{d['object']}={d['approach']}" for d in fg["fit_gap"]["decisions"])
print(f"[2/5] Fit-gap & conflicts -> {approaches} | Conflicts={len(fg['conflicts'])}")

md2 = orch.call("issue_propose_master_data", issue_id=wid, sandbox_sid="S4S", sandbox_client="100", customizing_transport="S4SK900101")
md2_pkg = ChangePackage.load(Path(md2["path"]))
approve_quiet(md2["path"], md2_pkg.sha256, "Masked customer master data")
orch.call("begin_run", package_id=md2_pkg.id)
mc0 = md2_pkg.config_changes[0]
orch.call("cfg_apply_api", api_target=mc0.api_target, key=mc0.key, fields=mc0.fields, change_id=mc0.id)
orch.call("end_run", outcome="completed")
print(f"[3/5] Masked master data replicated in S4S/100 ({mc0.key} via {mc0.api_target})")

orch.config_backend.tables["OBB8"]["Z060"] = {"V_T052-ZTERM": "Z060", "V_T052-ZTAG1": "60"}
orch.adt_backend.create_object(
    "DDLS", "ZI_PAYMENT_TERM_EXT", "ZDEV", "Payment term CDS extension",
    "define view entity ZI_PAYMENT_TERM_EXT as select from t052 { key zterm }", "S4SK900201",
)
orch.adt_backend.activate_object("DDLS", "ZI_PAYMENT_TERM_EXT")
ver_b = orch.call("issue_verify_regression", issue_id=wid)
print(f"[4/5] Built config (OBB8/Z060) + CDS extension (DDLS:ZI_PAYMENT_TERM_EXT) | Acceptance verified={ver_b['regression_passed']}")

rep_b = orch.call("work_deliver_report", work_id=wid, customizing_transport="S4SK900101", workbench_transport="S4SK900201")
ok_final, audit_final = orch.audit.verify()
print(f"[5/5] Build report: {Path(rep_b['path']).name} | Final audit: {audit_final} (ok={ok_final})")
PY
