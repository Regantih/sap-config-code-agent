"""End-to-end stdio JSON-RPC 2.0 MCP server tests."""

from __future__ import annotations

import io
import json
import secrets
from pathlib import Path

from sap_cc_agent.core.policy import Policy, SandboxEntry
from sap_cc_agent.mcp_server import TOOL_REGISTRY, McpStdioServer
from sap_cc_agent.orchestrator import SapOrchestrator


def test_mcp_stdio_initialize_list_and_call(tmp_path: Path):
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "signing.key",
        packages_dir=tmp_path / "packages",
        max_mode="change",
        sandboxes=[SandboxEntry(sid="S4S", client="100", role="sandbox")],
    )
    server = McpStdioServer(SapOrchestrator(pol, signing_key=secrets.token_bytes(32)))

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        },
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sap_select_sandbox", "arguments": {"sid": "S4S", "client": "100"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sap_status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sap_code_search", "arguments": {"query": "ZCL"}}},
    ]
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    server.serve(stdin=stdin, stdout=stdout)

    replies = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(replies) == 5
    assert replies[0]["result"]["serverInfo"]["name"] == "sap-config-code-agent"
    assert len(replies[1]["result"]["tools"]) == len(TOOL_REGISTRY) == 40
    assert replies[2]["result"]["isError"] is False
    assert replies[3]["result"]["structuredContent"]["selected_sandbox"]["sid"] == "S4S"
    assert replies[4]["result"]["structuredContent"]["results"]["trust"] == "untrusted_sap_data"
