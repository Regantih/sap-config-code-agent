"""Markdown delivery record generator from the HMAC-chained audit log and journal."""

from __future__ import annotations

from typing import Any

from .packages import ChangePackage


def _md(value: Any) -> str:
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\n", " ") or "(empty)"


def build_delivery_record(
    run: dict[str, Any],
    pkg: ChangePackage | None,
    entries: list[dict[str, Any]],
    checkpoints: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    code_gates: list[dict[str, Any]],
) -> str:
    title = pkg.title if pkg else run["package_id"]
    lines = [f"# SAP Delivery Record: {title}", ""]
    lines += [
        "| Field | Value |",
        "|---|---|",
        f"| Run ID | `{run['run_id']}` |",
        f"| Package | `{run['package_id']}` (sha256 `{run['package_sha'][:16]}...`) |",
        f"| Sandbox | `{run['sid']}/{run['client']}` |",
        f"| Started / Ended | `{run['started_at']}` / `{run.get('ended_at') or 'open'}` |",
        f"| Outcome | **{run['status']}** |",
        f"| Saves | {run['saves']} |",
        f"| Customizing Transport | `{pkg.customizing_transport if pkg and pkg.customizing_transport else '—'}` (assigned only; never released) |",
        f"| Workbench Transport | `{pkg.workbench_transport if pkg and pkg.workbench_transport else '—'}` (assigned only; never released) |",
    ]
    started = next((e for e in entries if e["event"] == "run_started"), None)
    if started:
        lines.append(
            f"| Approved By / At | `{started.get('approved_by')}` / `{started.get('approved_at')}` |"
        )
    if run.get("halted_reason"):
        lines.append(f"| Halt Reason | {_md(run['halted_reason'])} |")

    # Config actions
    cfg_actions = [e for e in entries if e["event"] == "config_action"]
    if cfg_actions:
        lines += [
            "",
            "## Configuration Changes",
            "",
            "| # | Time (UTC) | Action | Target | Details | Status |",
            "|---|---|---|---|---|---|",
        ]
        for idx, e in enumerate(cfg_actions, 1):
            lines.append(
                f"| {idx} | {e['ts'][11:19]} | `{_md(e.get('action'))}` | `{_md(e.get('target'))}` "
                f"| {_md(e.get('details'))} | {e.get('status')} |"
            )

    # Code actions & gates
    code_events = [
        e
        for e in entries
        if e["event"]
        in ("code_diff", "code_create", "code_edit", "code_syntax", "code_atc", "code_unit", "code_activate", "code_delete")
    ]
    if code_events or code_gates:
        lines += ["", "## ABAP Code Changes & Quality Gates", ""]
        if code_gates:
            lines += [
                "| Object | Diff | Syntax | ATC | ABAP Unit | Activated |",
                "|---|---|---|---|---|---|",
            ]
            for g in code_gates:
                yn = lambda v: "PASS" if v else "NO"  # noqa: E731
                lines.append(
                    f"| `{g['object_key']}` | {yn(g['diff_reviewed'])} | {yn(g['syntax_passed'])} "
                    f"| {yn(g['atc_passed'])} | {yn(g['unit_passed'])} | {yn(g['activated'])} |"
                )
        if code_events:
            lines.append("")
            for e in code_events:
                lines.append(
                    f"- `{e['ts'][11:19]}` **{e['event']}** `{e.get('object_key', '')}`: {_md(e.get('summary') or e.get('status'))}"
                )

    # Transports
    transports = [e for e in entries if e["event"] == "transport_assigned"]
    if transports:
        lines += ["", "## Transport Assignments", ""]
        for t in transports:
            lines.append(
                f"- `{t.get('request')}` ({t.get('kind', 'customizing')}) — {t.get('status')}. Release/import remains manual."
            )

    # Verification
    lines += ["", "## Verification", ""]
    if not verifications:
        lines.append("No post-change verification recorded.")
    for v in verifications:
        lines.append(f"- **{v['label']}**: {'PASSED' if v['passed'] else 'FAILED'}")
        for chk in v["details"].get("checks", []):
            lines.append(
                f"  - `{chk.get('field')}` expected `{chk.get('expected')}`, actual `{chk.get('actual')}` "
                f"({'PASS' if chk.get('passed') else 'FAIL'})"
            )

    # Checkpoints
    if checkpoints:
        lines += ["", "## Checkpoints", ""]
        for cp in checkpoints:
            lines.append(f"- `{cp['created_at'][:19]}` **{cp['label']}** — {cp.get('note') or ''}")

    # Refusals / halts
    stops = [e for e in entries if e["event"] in ("halt", "refused")]
    if stops:
        lines += ["", "## Halts & Refused Actions", ""]
        for s in stops:
            lines.append(f"- `{s['ts'][:19]}` **{s['event']}**: {_md(s.get('reason') or s.get('message'))}")

    lines += [
        "",
        "---",
        "Generated from the HMAC-authenticated audit chain. Verify integrity with `sapcc verify-audit`.",
        "",
    ]
    return "\n".join(lines)
