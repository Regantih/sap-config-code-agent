"""Unit tests for ABAP Cloud codegen, Clean Core static lint, write-test-fix loop, and BYOK LLM providers.

Mocks/stubs are used ONLY inside unit tests.
"""
from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from sap_cc_agent.code_mod.mock_backend import MockAdtBackend
from sap_cc_agent.core.packages import ApprovalStore, ChangePackage
from sap_cc_agent.core.policy import Policy, PolicyViolation, SandboxEntry
from sap_cc_agent.llm.codegen import (
    generate_abap_code,
    lint_abap_cloud_source,
)
from sap_cc_agent.llm.provider import (
    BedrockProvider,
    GeminiProvider,
    LlmConfigError,
    LlmProvider,
    OpenAICompatibleProvider,
    build_llm_provider,
    detect_llm_provider,
)
from sap_cc_agent.llm.reasoning import reason_fit_gap
from sap_cc_agent.orchestrator import SapOrchestrator


class _SequenceProvider(LlmProvider):
    """Deterministic unit-test double returning a sequence of JSON payloads."""

    def __init__(self, responses: list[dict[str, Any]], *, name: str = "test_double", model: str = "stub-1"):
        self.name = name
        self.model = model
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_payload: Any,
        schema: dict[str, Any],
        images: list[tuple[str, bytes]] | None = None,
        provenance: str = "sap_data",
    ) -> dict[str, Any]:
        self.calls.append({"system": system_prompt, "payload": user_payload, "schema": schema, "provenance": provenance})
        if not self._responses:
            raise AssertionError("No more stub responses")
        return self._responses.pop(0)


def _clean_cds_artifact(name: str = "ZI_PAYMENT_TERM_EXT") -> dict[str, Any]:
    return {
        "object_type": "DDLS",
        "object_name": name,
        "description": "ABAP Cloud CDS view entity exposing Z060 payment term net days",
        "source": (
            "@AccessControl.authorizationCheck: #CHECK\n"
            f"define view entity {name}\n"
            "  as select from I_PaymentTerms\n"
            "{\n"
            "  key PaymentTerms,\n"
            "      NetDueIntervalInDays\n"
            "}\n"
        ),
        "unit_test_class_name": "ZCL_TEST_PAYMENT_TERM_EXT",
        "unit_test_source": (
            "CLASS zcl_test_payment_term_ext DEFINITION PUBLIC FINAL CREATE PUBLIC\n"
            "  FOR TESTING RISK LEVEL HARMLESS DURATION SHORT.\n"
            "  PRIVATE SECTION.\n"
            "    METHODS test_net_days FOR TESTING.\n"
            "ENDCLASS.\n"
            "CLASS zcl_test_payment_term_ext IMPLEMENTATION.\n"
            "  METHOD test_net_days.\n"
            "    cl_abap_unit_assert=>assert_true( abap_true ).\n"
            "  ENDMETHOD.\n"
            "ENDCLASS.\n"
        ),
        "released_apis_used": ["I_PaymentTerms", "CL_ABAP_UNIT_ASSERT"],
        "clean_core_notes": "Uses C1-released CDS view I_PaymentTerms only.",
    }


def _make_policy(tmp_path: Path, *, max_iterations: int = 3) -> Policy:
    return Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "key",
        packages_dir=tmp_path / "packages",
        max_mode="change",
        backend="mock",
        config_backend="mock",
        adt_backend="mock",
        llm_provider="none",
        codegen_max_iterations=max_iterations,
        sandboxes=[SandboxEntry(sid="S4S", client="100", role="sandbox")],
    )


def _start_local_http(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


# ---------------------------------------------------------------------------
# Multi-provider BYOK tests
# ---------------------------------------------------------------------------

def test_openai_compatible_provider_and_azure_header() -> None:
    captured: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            captured["path"] = self.path
            captured["auth"] = self.headers.get("Authorization")
            captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            payload = {
                "choices": [{"message": {"content": json.dumps(_clean_cds_artifact())}}]
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv, base = _start_local_http(Handler)
    try:
        # Works with OpenRouter/Groq/Ollama-style endpoint (and even with empty key for local Ollama).
        prov = OpenAICompatibleProvider(base_url=f"{base}/v1", api_key="test-key", model="qwen2.5-coder:14b")
        art = generate_abap_code(
            prov,
            {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension", "requirement": "Z060 CDS"},
        )
        assert art["object_name"] == "ZI_PAYMENT_TERM_EXT"
        assert art["provider"] == "openai_compatible"
        assert captured["path"] == "/v1/chat/completions"
        assert captured["auth"] == "Bearer test-key"
    finally:
        srv.shutdown()

    # Missing base URL raises clear LlmConfigError.
    with pytest.raises(LlmConfigError, match="SAPCC_LLM_BASE_URL"):
        OpenAICompatibleProvider(base_url="", api_key="", model="local")


def test_gemini_provider_with_local_stub() -> None:
    captured: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            captured["path"] = self.path
            captured["api_key"] = self.headers.get("x-goog-api-key")
            captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            fg_payload = {
                "recommended_approach": "config_plus_extension",
                "entries": [
                    {
                        "object": "DDLS:ZI_PAYMENT_TERM_EXT",
                        "classification": "extension",
                        "rationale": "Clean Core CDS extension",
                        "clean_core_note": "Uses released I_PaymentTerms",
                    }
                ],
                "risks": [],
            }
            raw = json.dumps(
                {"candidates": [{"content": {"parts": [{"text": json.dumps(fg_payload)}]}}]}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv, base = _start_local_http(Handler)
    try:
        prov = GeminiProvider(api_key="gem-test-key", model="gemini-2.5-flash", base_url=base)
        fg = reason_fit_gap(prov, {"title": "Z060", "requirement": "Add Z060 CDS"}, conflicts=[])
        assert fg["recommended_approach"] == "config_plus_extension"
        assert captured["api_key"] == "gem-test-key"
        assert "/v1beta/models/gemini-2.5-flash:generateContent" in captured["path"]
    finally:
        srv.shutdown()

    with pytest.raises(LlmConfigError, match="GEMINI_API_KEY"):
        GeminiProvider(api_key="")


def test_bedrock_provider_with_injected_client() -> None:
    class _FakeBedrockClient:
        def __init__(self) -> None:
            self.last_kwargs: dict[str, Any] = {}

        def converse(self, **kwargs: Any) -> dict[str, Any]:
            self.last_kwargs = kwargs
            return {
                "output": {
                    "message": {
                        "content": [{"text": json.dumps(_clean_cds_artifact("ZCL_BEDROCK_DEMO"))}]
                    }
                }
            }

    fake = _FakeBedrockClient()
    prov = BedrockProvider(model="us.anthropic.claude-sonnet-4-20250514-v1:0", region="us-east-1", client=fake)
    art = generate_abap_code(
        prov,
        {"object_type": "DDLS", "object_name": "ZCL_BEDROCK_DEMO", "classification": "custom_code", "requirement": "demo"},
    )
    assert art["provider"] == "bedrock"
    assert art["object_name"] == "ZCL_BEDROCK_DEMO"
    assert fake.last_kwargs["modelId"] == "us.anthropic.claude-sonnet-4-20250514-v1:0"


def test_provider_auto_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "SAPCC_LLM_PROVIDER",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "SAPCC_LLM_BASE_URL",
        "SAPCC_LLM_API_KEY",
        "AWS_BEDROCK_MODEL",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
    ):
        monkeypatch.delenv(var, raising=False)

    assert detect_llm_provider() == "anthropic"

    monkeypatch.setenv("GEMINI_API_KEY", "g-key")
    assert detect_llm_provider() == "gemini"
    assert isinstance(build_llm_provider(), GeminiProvider)

    monkeypatch.delenv("GEMINI_API_KEY")
    monkeypatch.setenv("SAPCC_LLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("SAPCC_LLM_MODEL", "qwen2.5-coder:14b")
    assert detect_llm_provider() == "openai_compatible"
    assert isinstance(build_llm_provider(), OpenAICompatibleProvider)

    monkeypatch.setenv("SAPCC_LLM_PROVIDER", "unknown_xyz")
    with pytest.raises(LlmConfigError, match="Unsupported LLM provider"):
        build_llm_provider()


# ---------------------------------------------------------------------------
# Clean Core static linter & codegen validation tests
# ---------------------------------------------------------------------------

def test_static_linter_flags_forbidden_statements_and_unreleased_objects() -> None:
    bad_source = (
        "CLASS zcl_bad IMPLEMENTATION.\n"
        "  METHOD run.\n"
        "    SELECT * FROM bseg INTO TABLE @DATA(lt_bseg).\n"
        "    CALL TRANSACTION 'FB01'.\n"
        "    CALL FUNCTION 'RFC_READ_TABLE'.\n"
        "  ENDMETHOD.\n"
        "ENDCLASS.\n"
    )
    res = lint_abap_cloud_source("CLAS", "ZCL_BAD", bad_source, allowed_namespaces=("Z", "Y"))
    assert res["passed"] is False
    assert res["compiled"] is False
    assert res["verification_status"] == "not_compiled_static_lint_only"
    rules = {f["rule"] for f in res["findings"]}
    assert "FORBIDDEN_CALL_TRANSACTION" in rules
    assert "UNRELEASED_SAP_OBJECT" in rules


def test_codegen_rejects_standard_config_and_bad_namespace() -> None:
    prov = _SequenceProvider([_clean_cds_artifact("CL_STANDARD_FORBIDDEN")])
    with pytest.raises(ValueError, match="custom_code"):
        generate_abap_code(prov, {"object": "V_T052", "classification": "standard_config"})

    with pytest.raises(PolicyViolation, match="allowed customer namespaces"):
        generate_abap_code(
            prov,
            {"object_type": "DDLS", "object_name": "ZI_TEST", "classification": "extension"},
            allowed_namespaces=("Z", "Y"),
        )


# ---------------------------------------------------------------------------
# Orchestrator offline codegen & live write-test-fix loop tests
# ---------------------------------------------------------------------------

def test_offline_codegen_revises_lint_finding_and_writes_package(tmp_path: Path) -> None:
    bad_art = _clean_cds_artifact("ZI_PAYMENT_TERM_EXT")
    bad_art["source"] = "SELECT * FROM bseg INTO TABLE @DATA(lt_x).\n"
    good_art = _clean_cds_artifact("ZI_PAYMENT_TERM_EXT")

    prov = _SequenceProvider([bad_art, good_art])
    orch = SapOrchestrator(_make_policy(tmp_path), signing_key=secrets.token_bytes(32), llm_provider=prov)

    # Production SID must be refused.
    with pytest.raises(PolicyViolation):
        orch.tool_code_generate(
            {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"},
            sandbox_sid="PRD",
            sandbox_client="100",
        )

    res = orch.tool_code_generate(
        {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"},
        sandbox_sid="S4S",
        sandbox_client="100",
        workbench_transport="S4SK900201",
    )
    assert res["status"] == "generated_not_compiled"
    assert res["compiled"] is False
    assert res["iterations_used"] == 2
    assert res["artifact"]["static_lint"]["passed"] is True
    assert Path(res["source_files"]["source_path"]).exists()
    assert res["package"]["status"] == "ok"


def test_write_test_fix_loop_passes_after_atc_revision_and_stops_at_max(tmp_path: Path) -> None:
    # Build a mock ADT backend that fails ATC on iteration 1 and passes on iteration 2.
    class _FlakyAtcMockBackend(MockAdtBackend):
        def __init__(self) -> None:
            super().__init__("S4S", "100")
            self.atc_calls = 0

        def run_atc(self, object_type: str, object_name: str, variant: str = "DEFAULT") -> dict[str, Any]:
            self.atc_calls += 1
            if self.atc_calls == 1:
                return {"findings": [{"priority": 1, "check_id": "CLEAN_CORE", "message": "Missing @EndUserText.label"}]}
            return {"findings": []}

    policy = _make_policy(tmp_path, max_iterations=3)
    key = secrets.token_bytes(32)
    adt = _FlakyAtcMockBackend()
    art1 = _clean_cds_artifact("ZI_PAYMENT_TERM_EXT")
    art2 = _clean_cds_artifact("ZI_PAYMENT_TERM_EXT")
    art2["source"] = "@EndUserText.label: 'Payment Term Z060'\n" + art2["source"]
    prov = _SequenceProvider([art1, art2])

    orch = SapOrchestrator(policy, signing_key=key, adt_backend=adt, llm_provider=prov)
    orch.tool_select_sandbox("S4S", "100")

    pkg_toml = (
        '[package]\nid = "CODE-WTF-1"\ntitle = "WTF test"\ndescription = "Test"\n'
        'sid = "S4S"\nclient = "100"\nmax_saves = 5\nmax_commands = 100\nexpires = "2027-12-31"\n\n'
        '[transports]\nworkbench = "S4SK900201"\n\n'
        '[[code_objects]]\nobject_type = "DDLS"\nobject_name = "ZI_PAYMENT_TERM_EXT"\n'
        'abap_package = "ZDEV"\naction = "upsert"\ndescription = "CDS"\n\n'
        '[code_gates]\nrequire_atc = true\nmax_atc_priority = 2\nrequire_unit_tests = true\nallow_delete = false\n'
    )
    orch.tool_propose_package("wtf-1", pkg_toml)
    pkg = ChangePackage.load(policy.packages_dir / "proposed" / "wtf-1.toml")
    ApprovalStore(policy.state_dir, key).approve(pkg)
    orch.tool_begin_run("CODE-WTF-1")

    res = orch.tool_code_write_test_fix(
        {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"}
    )
    assert res["status"] == "passed"
    assert res["compiled"] is True
    assert res["iterations_used"] == 2
    assert res["workbench_transport"] == "S4SK900201"
    assert res["transport_released"] is False
    assert len(prov.calls) == 2

    # Now verify hard stop at max_iterations when findings persist.
    class _AlwaysFailAtcBackend(MockAdtBackend):
        def run_atc(self, object_type: str, object_name: str, variant: str = "DEFAULT") -> dict[str, Any]:
            return {"findings": [{"priority": 1, "check_id": "SLIN", "message": "Persistent P1 ATC error"}]}

    policy2 = _make_policy(tmp_path / "run2", max_iterations=2)
    prov2 = _SequenceProvider([art1, art2])
    orch2 = SapOrchestrator(policy2, signing_key=key, adt_backend=_AlwaysFailAtcBackend(), llm_provider=prov2)
    orch2.tool_select_sandbox("S4S", "100")
    orch2.tool_propose_package("wtf-2", pkg_toml)
    pkg2 = ChangePackage.load(policy2.packages_dir / "proposed" / "wtf-2.toml")
    ApprovalStore(policy2.state_dir, key).approve(pkg2)
    orch2.tool_begin_run("CODE-WTF-1")

    fail_res = orch2.tool_code_write_test_fix(
        {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"}
    )
    assert fail_res["status"] == "failed_max_iterations"
    assert fail_res["iterations_used"] == 2
    assert fail_res["transport_released"] is False
    assert len(fail_res["remaining_findings"]) == 1
