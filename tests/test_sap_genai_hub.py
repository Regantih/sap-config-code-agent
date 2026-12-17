"""Unit tests for the SAP Generative AI Hub (SAP AI Core) BYOK LLM provider.

Mocks/local HTTP stubs are used ONLY inside unit tests.
This provider is implemented against the documented SAP AI Core REST API and is NOT live-verified.
"""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from sap_cc_agent.core.policy import Policy
from sap_cc_agent.llm.codegen import generate_abap_code
from sap_cc_agent.llm.provider import (
    DEFAULT_CODEGEN_MAX_TOKENS,
    LlmConfigError,
    LlmResponseError,
    SapGenAiHubProvider,
    build_llm_provider,
    detect_llm_provider,
    has_configured_llm_env,
)


def _start_local_http(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _sample_cds_json() -> str:
    return json.dumps(
        {
            "object_type": "DDLS",
            "object_name": "ZI_PAYMENT_TERM_EXT",
            "description": "ABAP Cloud CDS view entity exposing Z060 payment term net days",
            "source": (
                "@AccessControl.authorizationCheck: #CHECK\n"
                "define view entity ZI_PAYMENT_TERM_EXT\n"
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
    )


def test_sap_genai_hub_oauth_caching_refresh_and_direct_anthropic_inference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SAPCC_LLM_MAX_TOKENS", raising=False)
    state: dict[str, Any] = {
        "token_calls": 0,
        "inference_calls": [],
        "truncate": False,
        "now": 1000.0,
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            if self.path == "/oauth/token":
                state["token_calls"] += 1
                expected_basic = base64.b64encode(b"my-client-id:my-client-secret").decode("ascii")
                assert self.headers.get("Authorization") == f"Basic {expected_basic}"
                assert "grant_type=client_credentials" in raw_body
                resp = {"access_token": f"tok-{state['token_calls']}", "expires_in": 300}
            else:
                body = json.loads(raw_body)
                state["inference_calls"].append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "resource_group": self.headers.get("AI-Resource-Group"),
                        "body": body,
                    }
                )
                if state["truncate"]:
                    resp = {"stop_reason": "max_tokens", "content": [{"type": "text", "text": '{"ok": tr'}]}
                else:
                    resp = {"stop_reason": "end_turn", "content": [{"type": "text", "text": _sample_cds_json()}]}

            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv, base = _start_local_http(Handler)
    try:
        prov = SapGenAiHubProvider(
            auth_url=base,
            client_id="my-client-id",
            client_secret="my-client-secret",
            base_url=base,
            resource_group="sap-dev-rg",
            deployment_id="dep-claude-01",
            model="anthropic--claude-3.5-sonnet",
            clock=lambda: state["now"],
        )

        # Call 1 via generate_abap_code -> sends max_tokens=8192 and fetches token #1.
        art = generate_abap_code(
            prov,
            {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"},
        )
        assert art["provider"] == "sap-genai-hub"
        assert art["object_name"] == "ZI_PAYMENT_TERM_EXT"
        assert state["token_calls"] == 1
        assert state["inference_calls"][-1]["path"] == "/v2/inference/deployments/dep-claude-01/invoke"
        assert state["inference_calls"][-1]["resource_group"] == "sap-dev-rg"
        assert state["inference_calls"][-1]["auth"] == "Bearer tok-1"
        assert state["inference_calls"][-1]["body"]["max_tokens"] == DEFAULT_CODEGEN_MAX_TOKENS
        assert state["inference_calls"][-1]["body"]["anthropic_version"] == "bedrock-2023-05-31"

        # Call 2 within cache window -> reuses tok-1 (still 1 token fetch).
        state["now"] = 1100.0
        generate_abap_code(
            prov,
            {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"},
        )
        assert state["token_calls"] == 1
        assert state["inference_calls"][-1]["auth"] == "Bearer tok-1"

        # Call 3 after token expiry -> refreshes to tok-2.
        state["now"] = 1350.0
        generate_abap_code(
            prov,
            {"object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT", "classification": "extension"},
        )
        assert state["token_calls"] == 2
        assert state["inference_calls"][-1]["auth"] == "Bearer tok-2"

        # Truncation raises clear error naming SAPCC_LLM_MAX_TOKENS.
        state["truncate"] = True
        with pytest.raises(LlmResponseError, match="SAPCC_LLM_MAX_TOKENS"):
            prov.complete_json(
                system_prompt="s",
                user_payload={},
                schema={"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}},
                max_tokens=8192,
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_sap_genai_hub_orchestration_and_openai_modes_plus_deployment_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SAPCC_LLM_MAX_TOKENS", raising=False)
    schema = {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}
    seen: list[dict[str, Any]] = []
    mode_state = {"truncate": False}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(
                {
                    "method": "GET",
                    "path": self.path,
                    "resource_group": self.headers.get("AI-Resource-Group"),
                }
            )
            resp = {
                "resources": [
                    {
                        "id": "dep-orch-99",
                        "scenarioId": "orchestration",
                        "configurationName": "orchestration-default",
                        "status": "RUNNING",
                    },
                    {
                        "id": "dep-gpt4o-42",
                        "scenarioId": "foundation-models",
                        "status": "RUNNING",
                        "details": {"resources": {"backend_details": {"model": {"name": "gpt-4o"}}}},
                    },
                ]
            }
            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            if self.path == "/oauth/token":
                resp: dict[str, Any] = {"access_token": "tok-orch", "expires_in": 3600}
            elif self.path.endswith("/completion"):
                body = json.loads(raw_body)
                seen.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "resource_group": self.headers.get("AI-Resource-Group"),
                        "body": body,
                    }
                )
                finish = "length" if mode_state["truncate"] else "stop"
                resp = {
                    "orchestration_result": {
                        "choices": [{"finish_reason": finish, "message": {"content": '{"ok": true}'}}]
                    }
                }
            else:
                body = json.loads(raw_body)
                seen.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "resource_group": self.headers.get("AI-Resource-Group"),
                        "body": body,
                    }
                )
                finish = "length" if mode_state["truncate"] else "stop"
                resp = {"choices": [{"finish_reason": finish, "message": {"content": '{"ok": true}'}}]}

            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv, base = _start_local_http(Handler)
    try:
        # 1. Orchestration mode with auto-discovered deployment ID + default resource group "default".
        orch_prov = SapGenAiHubProvider(
            auth_url=f"{base}/oauth/token",
            client_id="cid",
            client_secret="csec",
            base_url=f"{base}/v2",
            model="anthropic--claude-3.5-sonnet",
            mode="orchestration",
        )
        assert orch_prov.resource_group == "default"
        assert orch_prov.complete_json(system_prompt="sys", user_payload={"a": 1}, schema=schema, max_tokens=8192) == {
            "ok": True
        }
        assert any(s["method"] == "GET" and s["path"] == "/v2/lm/deployments?status=RUNNING" for s in seen)
        orch_post = [s for s in seen if s["method"] == "POST" and s["path"].endswith("/completion")][-1]
        assert orch_post["path"] == "/v2/inference/deployments/dep-orch-99/completion"
        assert orch_post["resource_group"] == "default"
        llm_cfg = orch_post["body"]["orchestration_config"]["module_configurations"]["llm_module_configuration"]
        assert llm_cfg["model_name"] == "anthropic--claude-3.5-sonnet"
        assert llm_cfg["model_params"]["max_tokens"] == 8192

        mode_state["truncate"] = True
        with pytest.raises(LlmResponseError, match="SAPCC_LLM_MAX_TOKENS"):
            orch_prov.complete_json(system_prompt="sys", user_payload={}, schema=schema, max_tokens=8192)

        # 2. Direct OpenAI deployment with model-name discovery + max_completion_tokens + truncation check.
        mode_state["truncate"] = False
        oai_prov = SapGenAiHubProvider(
            auth_url=base,
            client_id="cid",
            client_secret="csec",
            base_url=base,
            model="gpt-4o",
            api_version="2024-06-01",
        )
        assert oai_prov.complete_json(system_prompt="sys", user_payload={}, schema=schema, max_tokens=6000) == {
            "ok": True
        }
        oai_post = [s for s in seen if s["method"] == "POST" and "/chat/completions" in s["path"]][-1]
        assert oai_post["path"] == "/v2/inference/deployments/dep-gpt4o-42/chat/completions?api-version=2024-06-01"
        assert oai_post["body"]["max_completion_tokens"] == 6000

        mode_state["truncate"] = True
        with pytest.raises(LlmResponseError, match="SAPCC_LLM_MAX_TOKENS"):
            oai_prov.complete_json(system_prompt="sys", user_payload={}, schema=schema, max_tokens=6000)
    finally:
        srv.shutdown()
        srv.server_close()


def test_sap_genai_hub_clear_errors_401_403_404_and_no_secret_leak() -> None:
    schema = {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}
    error_mode = {"status": 401}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.path == "/oauth/token":
                payload = json.dumps({"access_token": "tok-err", "expires_in": 3600}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(error_mode["status"])
            self.end_headers()
            self.wfile.write(b'{"message":"upstream error"}')

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv, base = _start_local_http(Handler)
    try:
        secret_val = "super-secret-do-not-leak-999"
        prov = SapGenAiHubProvider(
            auth_url=base,
            client_id="cid",
            client_secret=secret_val,
            base_url=base,
            resource_group="rg-finance",
            deployment_id="dep-missing-1",
            model="anthropic--claude-3.5-sonnet",
        )

        error_mode["status"] = 401
        with pytest.raises(LlmResponseError, match="401 Unauthorized") as exc401:
            prov.complete_json(system_prompt="s", user_payload={}, schema=schema)
        assert secret_val not in str(exc401.value)

        error_mode["status"] = 403
        with pytest.raises(LlmResponseError, match="403 Forbidden") as exc403:
            prov.complete_json(system_prompt="s", user_payload={}, schema=schema)
        assert "rg-finance" in str(exc403.value)
        assert secret_val not in str(exc403.value)

        error_mode["status"] = 404
        with pytest.raises(LlmResponseError, match="404") as exc404:
            prov.complete_json(system_prompt="s", user_payload={}, schema=schema)
        assert "dep-missing-1" in str(exc404.value)
        assert secret_val not in str(exc404.value)
    finally:
        srv.shutdown()
        srv.server_close()


def test_sap_genai_hub_env_detection_factory_missing_config_and_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for var in (
        "SAPCC_LLM_PROVIDER",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "SAPCC_LLM_BASE_URL",
        "AWS_BEDROCK_MODEL",
        "AICORE_AUTH_URL",
        "AICORE_CLIENT_ID",
        "AICORE_CLIENT_SECRET",
        "AICORE_BASE_URL",
        "AICORE_RESOURCE_GROUP",
        "AICORE_DEPLOYMENT_ID",
        "AICORE_MODE",
        "SAPCC_LLM_MAX_TOKENS",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(LlmConfigError, match="AICORE_AUTH_URL"):
        build_llm_provider("sap-genai-hub")

    monkeypatch.setenv("AICORE_AUTH_URL", "https://auth.example.com")
    monkeypatch.setenv("AICORE_CLIENT_ID", "cid")
    monkeypatch.setenv("AICORE_CLIENT_SECRET", "csec")
    monkeypatch.setenv("AICORE_BASE_URL", "https://api.ai.example.com")

    assert has_configured_llm_env() is True
    assert detect_llm_provider() == "sap-genai-hub"

    pol_file = tmp_path / "policy.toml"
    pol_file.write_text(
        '[server]\nmax_mode = "change"\nbackend = "mock"\n\n'
        '[llm]\nprovider = "sap-genai-hub"\nmodel = "anthropic--claude-3.5-sonnet"\n'
        'max_tokens = 12000\nresource_group = "custom-rg"\ndeployment_id = "dep-pol-1"\naicore_mode = "orchestration"\n',
        encoding="utf-8",
    )
    pol = Policy.load(pol_file)
    prov = build_llm_provider(
        pol.llm_provider,
        model=pol.llm_model,
        max_tokens=pol.llm_max_tokens,
        resource_group=pol.llm_resource_group,
        deployment_id=pol.llm_deployment_id,
        aicore_mode=pol.llm_aicore_mode,
    )
    assert isinstance(prov, SapGenAiHubProvider)
    assert prov.name == "sap-genai-hub"
    assert prov.resource_group == "custom-rg"
    assert prov.deployment_id == "dep-pol-1"
    assert prov.mode == "orchestration"
    assert prov.max_tokens == 12000
