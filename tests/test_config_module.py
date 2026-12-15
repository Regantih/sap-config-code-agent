"""Tests for Config module: OBB8 batch, OData API, partial-dirty fix, F8 guard, checkboxes, recovery."""

from __future__ import annotations

import secrets
from pathlib import Path

from sap_cc_agent.core.packages import ChangePackage
from sap_cc_agent.core.policy import Policy, SandboxEntry
from sap_cc_agent.orchestrator import SapOrchestrator


def _setup_orchestrator(tmp_path: Path) -> tuple[SapOrchestrator, ChangePackage]:
    key = secrets.token_bytes(32)
    pkg_dir = tmp_path / "packages"
    pkg_dir.mkdir(parents=True)
    pkg_file = pkg_dir / "cfg-z045.toml"
    pkg_file.write_text(
        '[package]\nid = "CFG-Z045"\ntitle = "Payment term Z045"\nsid = "S4S"\nclient = "100"\n'
        'transactions = ["OBB8", "SE16"]\nmax_saves = 2\n'
        '[transports]\ncustomizing = "S4SK900101"\n'
        '[[config_changes]]\nid = "pt1"\nobject = "V_T052"\nkey = "Z045"\ntransaction = "OBB8"\n'
        'fields = { "V_T052-ZTERM" = "Z045", "V_T052-ZTAG1" = "45", "FAIL_ME" = "BOOM" }\n'
        'checkboxes = { "V_T052-KOART_D" = true }\n'
        '[values]\nallowed = ["Z045"]\n',
        encoding="utf-8",
    )
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "signing.key",
        packages_dir=pkg_dir,
        max_mode="change",
        sandboxes=[SandboxEntry(sid="S4S", client="100", role="sandbox")],
        navigate_allowlist=["OBB8", "SE16"],
        execute_allowed_transactions=["SE16"],
    )
    orch = SapOrchestrator(pol, signing_key=key)
    pkg = ChangePackage.load(pkg_file)
    orch.approvals.approve(pkg)
    orch.call("select_sandbox", sid="S4S", client="100")
    return orch, pkg


def test_full_config_lifecycle_save_transport_verify(tmp_path: Path):
    orch, _ = _setup_orchestrator(tmp_path)
    run = orch.call("begin_run", package_id="CFG-Z045")
    assert run["status"] == "ok"

    assert orch.call("cfg_start_transaction", tcode="OBB8")["status"] == "ok"
    batch = orch.call(
        "cfg_apply_batch",
        change_id="pt1",
        steps=[
            {"action": "set_text", "field": "V_T052-ZTERM", "value": "Z045"},
            {"action": "set_text", "field": "V_T052-ZTAG1", "value": "45"},
            {"action": "set_checkbox", "field": "V_T052-KOART_D", "selected": True},
            {"action": "key", "key": "save"},
        ],
    )
    assert batch["status"] == "ok"
    assert batch["saved"] is True

    tr = orch.call("cfg_assign_transport")
    assert tr["status"] == "ok"
    assert tr["request"] == "S4SK900101"

    ver = orch.call(
        "cfg_verify",
        key="Z045",
        expectations=[
            {"field": "V_T052-ZTERM", "expected": "Z045"},
            {"field": "V_T052-ZTAG1", "expected": "45"},
            {"field": "V_T052-KOART_D", "expected": True},
        ],
    )
    assert ver["passed"] is True
    assert orch.call("end_run", outcome="completed")["status"] == "ok"
    assert orch.audit.verify()[0] is True


def test_partial_batch_failure_marks_run_dirty(tmp_path: Path):
    """Regression test for AUDIT R1: failed batch after mutating step must still set dirty=1."""
    orch, _ = _setup_orchestrator(tmp_path)
    run = orch.call("begin_run", package_id="CFG-Z045")
    orch.call("cfg_start_transaction", tcode="OBB8")
    res = orch.call(
        "cfg_apply_batch",
        change_id="pt1",
        steps=[
            {"action": "set_text", "field": "V_T052-ZTERM", "value": "Z045"},
            {"action": "set_text", "field": "FAIL_ME", "value": "BOOM"},
        ],
    )
    assert res["status"] == "error"
    assert orch.journal.run(run["run_id"])["dirty"] == 1


def test_checkbox_and_execute_f8_and_post_action_tcode_guards(tmp_path: Path):
    """Regression tests for AUDIT S3 and S5."""
    orch, _ = _setup_orchestrator(tmp_path)
    orch.call("begin_run", package_id="CFG-Z045")
    orch.call("cfg_start_transaction", tcode="OBB8")

    # Unapproved checkbox value -> refused + halt
    bad_chk = orch.call(
        "cfg_apply_batch",
        change_id="pt1",
        steps=[{"action": "set_checkbox", "field": "V_T052-KOART_D", "selected": False}],
    )
    assert bad_chk["status"] == "refused"
    assert bad_chk["code"] == "CHECKBOX_NOT_APPROVED"
    assert bad_chk["halted"] is True

    # Resume and test F8 execute guard in a disallowed tcode
    orch.journal.update_run(orch.journal.active_run()["run_id"], status="active", halted_reason=None)
    orch.config_backend.current_tcode = "FB60"
    bad_f8 = orch.call("cfg_apply_batch", steps=[{"action": "key", "key": "execute"}])
    assert bad_f8["status"] == "refused"
    assert bad_f8["code"] == "EXECUTE_NOT_ALLOWED"

    # Post-action transition into blocked transaction -> halts run
    orch.config_backend.current_tcode = "OBB8"
    orch.config_backend.inject_post_action_tcode = "SU01"
    entered_blocked = orch.call("cfg_apply_batch", steps=[{"action": "key", "key": "enter"}])
    assert entered_blocked["status"] == "refused"
    assert entered_blocked["code"] == "ENTERED_BLOCKED_TRANSACTION"
    assert entered_blocked["halted"] is True


def test_recovery_reconciles_ok_late_save_accounting(tmp_path: Path):
    """Regression test for AUDIT R5: ok_late save updates saves & clears dirty."""
    orch, _ = _setup_orchestrator(tmp_path)
    run = orch.call("begin_run", package_id="CFG-Z045")
    rid = run["run_id"]
    orch.journal.update_run(rid, dirty=1)
    orch.journal.add_command("cmd-late-1", rid, "config.batch", {}, mutating=True)
    orch.config_backend.ledger["cmd-late-1"] = {"state": "done", "result": {"status": "ok", "saved": True}}

    rec = orch.call("cfg_recover")
    assert rec["status"] == "ok"
    updated = orch.journal.run(rid)
    assert updated["saves"] == 1
    assert updated["dirty"] == 0
