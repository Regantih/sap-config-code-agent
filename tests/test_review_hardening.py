"""Regression tests for security and correctness hardening from PR review."""

from __future__ import annotations

import io
import json
import secrets
from pathlib import Path

from sap_cc_agent.core.packages import ChangePackage
from sap_cc_agent.core.policy import Policy, SandboxEntry
from sap_cc_agent.mcp_server import McpStdioServer
from sap_cc_agent.orchestrator import SapOrchestrator


def _multi_sb_orch(tmp_path: Path) -> SapOrchestrator:
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "signing.key",
        packages_dir=tmp_path / "packages",
        max_mode="change",
        sandboxes=[
            SandboxEntry(sid="S4S", client="100", role="sandbox"),
            SandboxEntry(sid="SBX", client="200", role="sandbox"),
        ],
        navigate_allowlist=["OBB8"],
        execute_allowed_transactions=["SE16"],
    )
    return SapOrchestrator(pol, signing_key=secrets.token_bytes(32))


def test_second_sandbox_selectable_and_spec_path_traversal_blocked(tmp_path: Path):
    orch = _multi_sb_orch(tmp_path)
    assert orch.call("select_sandbox", sid="SBX", client="200")["status"] == "ok"

    # Attempting to read signing.key via spec_path is refused
    secret_file = tmp_path / "state" / "signing.key"
    secret_file.write_text("TOP_SECRET_KEY", encoding="utf-8")
    refused = orch.call(
        "req_intake",
        title="Read secret",
        requirement_text="test",
        spec_path=str(secret_file),
    )
    assert refused["status"] == "refused"
    assert refused["code"] == "SPEC_PATH_OUTSIDE_PACKAGES_DIR"


def test_revoked_approval_halts_open_run_and_api_scope_enforced(tmp_path: Path):
    orch = _multi_sb_orch(tmp_path)
    orch.call("select_sandbox", sid="S4S", client="100")
    pkg_dir = tmp_path / "packages"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    pfile = pkg_dir / "api.toml"
    pfile.write_text(
        '[package]\nid="API1"\nsid="S4S"\nclient="100"\nmax_saves=2\n'
        '[[config_changes]]\nid="c1"\nobject="O"\nkey="K1"\napi_target="odata:YY1_PAYMENT_RULE"\n'
        'fields={"F1"="V1"}\n',
        encoding="utf-8",
    )
    pkg = ChangePackage.load(pfile)
    orch.approvals.approve(pkg)
    orch.call("begin_run", package_id="API1")

    # Wrong key refused
    wrong_key = orch.call("cfg_apply_api", api_target="odata:YY1_PAYMENT_RULE", key="K2", fields={"F1": "V1"})
    assert wrong_key["status"] == "refused"
    assert wrong_key["code"] == "API_TARGET_NOT_APPROVED"

    # Revoke mid-run -> refused
    orch.journal.update_run(orch.journal.active_run()["run_id"], status="active", halted_reason=None)
    orch.approvals.revoke("API1")
    after_revoke = orch.call("cfg_apply_api", api_target="odata:YY1_PAYMENT_RULE", key="K1", fields={"F1": "V1"})
    assert after_revoke["status"] == "refused"
    assert after_revoke["code"] == "PACKAGE_NOT_APPROVED"


def test_jsonrpc_batch_and_api_field_merge(tmp_path: Path):
    orch = _multi_sb_orch(tmp_path)
    # API update preserves untouched fields
    orch.config_backend.apply_api_config("odata:YY1_PAYMENT_RULE", "K1", {"A": "1", "B": "2"}, {})
    res = orch.config_backend.apply_api_config("odata:YY1_PAYMENT_RULE", "K1", {"B": "3"}, {})
    assert res["new"] == {"A": "1", "B": "3"}

    # JSON-RPC batch does not crash the server
    server = McpStdioServer(orch)
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
    ]
    out = io.StringIO()
    server.serve(stdin=io.StringIO(json.dumps(batch) + "\n"), stdout=out)
    parsed = json.loads(out.getvalue().strip())
    assert isinstance(parsed, list) and len(parsed) == 2
