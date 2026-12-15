"""Markdown delivery record generator from the HMAC-chained audit log and journal."""

from __future__ import annotations

from typing import Any

from .packages import ChangePackage


def _escape_cell(value: Any) -> str:
    if value is None:
        return "—"
    cleaned = " ".join(str(value).splitlines()).replace("|", "\\|").strip()
    return cleaned if cleaned else "(empty)"


def _filter_events(entries: list[dict[str, Any]], *event_names: str) -> list[dict[str, Any]]:
    wanted = set(event_names)
    return [item for item in entries if item.get("event") in wanted]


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
    start_events = _filter_events(entries, "run_started")
    if start_events:
        first_start = start_events[0]
        lines.append(
            f"| Approved By / At | `{first_start.get('approved_by')}` / `{first_start.get('approved_at')}` |"
        )
    if run.get("halted_reason"):
        lines.append(f"| Halt Reason | {_escape_cell(run['halted_reason'])} |")

    cfg_actions = _filter_events(entries, "config_action")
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
                f"| {idx} | {e['ts'][11:19]} | `{_escape_cell(e.get('action'))}` | `{_escape_cell(e.get('target'))}` "
                f"| {_escape_cell(e.get('details'))} | {e.get('status')} |"
            )

    code_events = _filter_events(
        entries,
        "code_diff",
        "code_create",
        "code_edit",
        "code_syntax",
        "code_atc",
        "code_unit",
        "code_activate",
        "code_delete",
    )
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
                    f"- `{e['ts'][11:19]}` **{e['event']}** `{e.get('object_key', '')}`: {_escape_cell(e.get('summary') or e.get('status'))}"
                )

    assigned_transports = _filter_events(entries, "transport_assigned")
    if assigned_transports:
        lines += ["", "## Transport Assignments", ""]
        for t in assigned_transports:
            lines.append(
                f"- `{t.get('request')}` ({t.get('kind', 'customizing')}) — {t.get('status')}. Release/import remains manual."
            )

    lines += ["", "## Verification", ""]
    if not verifications:
        lines.append("No post-change verification recorded.")
    for item in verifications:
        verdict = "PASS" if item["passed"] else "FAIL"
        lines.append(f"- **{item['label']}** — {verdict}")
        for chk in item["details"].get("checks", []):
            lines.append(
                f"  - `{chk.get('field')}` expected `{chk.get('expected')}`, actual `{chk.get('actual')}` "
                f"({'PASS' if chk.get('passed') else 'FAIL'})"
            )

    if checkpoints:
        lines += ["", "## Checkpoints", ""]
        for cp in checkpoints:
            lines.append(f"- `{cp['created_at'][:19]}` **{cp['label']}** — {cp.get('note') or ''}")

    halt_events = _filter_events(entries, "halt", "refused")
    if halt_events:
        lines += ["", "## Halts & Refused Actions", ""]
        for s in halt_events:
            lines.append(
                f"- `{s['ts'][:19]}` **{s['event']}**: {_escape_cell(s.get('reason') or s.get('message'))}"
            )

    lines += [
        "",
        "---",
        "Generated from the HMAC-authenticated audit chain. Verify integrity with `sapcc verify-audit`.",
        "",
    ]
    return "\n".join(lines)
