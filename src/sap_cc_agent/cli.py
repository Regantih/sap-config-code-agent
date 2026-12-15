"""Human-only CLI (`sapcc`): key setup, package approvals, halt clearance, audit verification, MCP serve."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core.audit import AuditLog
from .core.envelope import generate_master_key, load_master_key
from .core.journal import Journal
from .core.packages import ApprovalStore, ChangePackage
from .core.policy import Policy

DEFAULT_CONFIG = os.environ.get(
    "SAPCC_CONFIG", str(Path(__file__).resolve().parents[2] / "config" / "policy.toml")
)


def _confirm_interactive(prompt: str, expected: str, *, require_tty: bool = True) -> bool:
    if require_tty and not sys.stdin.isatty():
        print("Refused: interactive human terminal required for approvals/halt clearance.", file=sys.stderr)
        return False
    return input(prompt).strip() == expected


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sapcc", description="SAP Config + Code Agent CLI")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("serve", help="Run the MCP server on stdio")
    sub.add_parser("init-key", help="Generate the 256-bit master signing key (mode 0600)")
    ap = sub.add_parser("approve", help="Approve a change package by SHA-256 (interactive)")
    ap.add_argument("package")
    ap.add_argument("--note", default="")
    ap.add_argument("--yes-demo-hash", default="", help=argparse.SUPPRESS)
    rv = sub.add_parser("revoke", help="Revoke a package approval")
    rv.add_argument("package_id")
    ch = sub.add_parser("clear-halt", help="Clear a halted run after human review (interactive)")
    ch.add_argument("run_id")
    ch.add_argument("--note", required=True)
    sub.add_parser("verify-audit", help="Verify the HMAC-authenticated audit hash chain")
    sub.add_parser("runs", help="List recent runs")

    args = parser.parse_args(argv)
    policy = Policy.load(Path(args.config))

    if args.cmd == "init-key":
        if policy.key_file.exists():
            print(f"Signing key file already present at {policy.key_file}")
            return 1
        generate_master_key(policy.key_file)
        print(f"Generated signing key: {policy.key_file} (0600)")
        return 0

    key = load_master_key(policy.key_file)

    if args.cmd == "serve":
        from .mcp_server import McpStdioServer
        from .orchestrator import SapOrchestrator

        McpStdioServer(SapOrchestrator(policy, signing_key=key)).serve()
        return 0

    if args.cmd == "approve":
        pkg = ChangePackage.load(Path(args.package))
        rendered = json.dumps(pkg.summary(), indent=2, ensure_ascii=False)
        print(rendered)
        print(f"\nPackage {pkg.id} | Sandbox {pkg.sid}/{pkg.client} | SHA-256 {pkg.sha256}")
        if args.yes_demo_hash:
            if policy.backend != "mock":
                print("Refused: --yes-demo-hash is only permitted when backend='mock'.", file=sys.stderr)
                return 1
            if args.yes_demo_hash != pkg.sha256[:8]:
                print("Hash mismatch. Not approved.")
                return 1
        elif not _confirm_interactive("Type first 8 hex chars of SHA-256 to approve: ", pkg.sha256[:8]):
            print("Not approved.")
            return 1
        rec = ApprovalStore(policy.state_dir, key).approve(pkg, args.note)
        AuditLog(policy.state_dir / "audit" / "audit.jsonl", key).append(
            "package_approved", package_id=pkg.id, sha256=pkg.sha256, approved_by=rec["approved_by"]
        )
        print(f"Approved {pkg.id} ({pkg.sha256[:12]}...).")
        return 0

    if args.cmd == "revoke":
        removed = ApprovalStore(policy.state_dir, key).revoke(args.package_id)
        AuditLog(policy.state_dir / "audit" / "audit.jsonl", key).append(
            "package_revoked", package_id=args.package_id
        )
        print(f"Approval removed for {args.package_id}." if removed else f"No active approval for {args.package_id}.")
        return 0 if removed else 1

    if args.cmd == "clear-halt":
        journal = Journal(policy.state_dir / "execution_journal.db")
        run = journal.run(args.run_id)
        if run is None or run.get("status") != "halted":
            print(f"Run {args.run_id} is not in halted state.")
            return 1
        print(f"Recorded halt cause: {run['halted_reason']}")
        if not _confirm_interactive("Type RESUME after verifying SAP state: ", "RESUME"):
            return 1
        journal.patch_run(args.run_id, status="active", halted_reason=None)
        AuditLog(policy.state_dir / "audit" / "audit.jsonl", key).append(
            "halt_cleared", run_id=args.run_id, note=args.note
        )
        print(f"Run {args.run_id} resumed.")
        return 0

    if args.cmd == "verify-audit":
        ok, msg = AuditLog(policy.state_dir / "audit" / "audit.jsonl", key).verify()
        print(msg)
        return 0 if ok else 2

    if args.cmd == "runs":
        for item in Journal(policy.state_dir / "execution_journal.db").list_runs():
            print(
                f"{item['run_id']} | status={item['status']:<10} | pkg={item['package_id']} | saves={item['saves']}"
            )
        return 0

    return 1
