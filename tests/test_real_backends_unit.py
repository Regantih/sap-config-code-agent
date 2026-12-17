"""Unit tests for v1.1 real backends (OData, ADT HTTP, Windows SAP GUI COM, LLM, TabPFN).

Uses local loopback HTTP servers and injected test doubles ONLY inside unit tests.
"""

from __future__ import annotations

import gzip
import http.server
import json
import secrets
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from sap_cc_agent.code_mod.adt_http import AdtHttpError, HttpAdtBackend
from sap_cc_agent.code_mod.service import CodeService
from sap_cc_agent.config_mod.odata_backend import (
    BatchSubRequest,
    ODataClient,
    ODataConfig,
    ODataConfigBackend,
    ODataError,
    replicate_hub_master_data,
)
from sap_cc_agent.config_mod.sapgui_win import SapGuiPlatformError, WindowsSapGuiBackend
from sap_cc_agent.core.audit import AuditLog
from sap_cc_agent.core.journal import Journal
from sap_cc_agent.core.policy import Policy, PolicyViolation, SandboxEntry
from sap_cc_agent.llm.provider import (
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_OPENAI_MODEL,
    AnthropicProvider,
    LlmConfigError,
    LlmResponseError,
    OpenAIProvider,
    validate_json_schema,
)
from sap_cc_agent.llm.reasoning import (
    FIT_GAP_SCHEMA,
    ROOT_CAUSE_SCHEMA,
    LlmVideoAnalyzer,
    extract_keyframes_ffmpeg,
    reason_fit_gap,
    reason_root_cause,
)
from sap_cc_agent.mcp_server import McpStdioServer
from sap_cc_agent.ml.tabpfn_service import MlRuntimeError, screen_master_data, triage_work_item
from sap_cc_agent.orchestrator import SapOrchestrator


def _start_server(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_odata_client_auth_paging_csrf_etag_batch_retry_and_replication(tmp_path: Path):
    state = {"flaky_calls": 0, "oauth_calls": 0, "last_if_match": "", "last_csrf": ""}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.headers.get("X-CSRF-Token") == "Fetch":
                self.send_response(200)
                self.send_header("X-CSRF-Token", "csrf-tok-123")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"d":{"results":[]}}')
                return
            if self.path.startswith("/flaky"):
                state["flaky_calls"] += 1
                if state["flaky_calls"] == 1:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b"transient")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"value":[{"ok":true}]}')
                return
            if self.path.startswith("/v4/items") and "page=2" not in self.path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                body = {
                    "value": [{"id": "1"}],
                    "@odata.nextLink": f"http://127.0.0.1:{self.server.server_port}/v4/items?page=2",
                }
                self.wfile.write(json.dumps(body).encode())
                return
            if "page=2" in self.path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"value": [{"id": "2"}]}).encode())
                return
            if "A_BusinessPartner" in self.path:
                payload = json.dumps(
                    {
                        "d": {
                            "results": [
                                {
                                    "BusinessPartner": "100001",
                                    "BusinessPartnerName": "Acme Corp",
                                    "EmailAddress": "ceo@acmecorp.com",
                                    "PhoneNumber": "+1-555-222-3333",
                                }
                            ]
                        }
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(gzip.compress(payload))
                return
            if "/Items('Z1')" in self.path:
                self.send_response(200)
                self.send_header("ETag", 'W/"etag-1"')
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"d": {"Key": "Z1", "Desc": "Old"}}).encode())
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"d": {"results": [{"ID": "SAMPLE_1"}]}}).encode())

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path.startswith("/oauth/token"):
                state["oauth_calls"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"access_token": "tok-xyz", "expires_in": 3600}).encode())
                return
            if self.path.endswith("/$batch"):
                self.send_response(202)
                self.send_header("Content-Type", "multipart/mixed; boundary=resp_b")
                self.end_headers()
                resp = (
                    "--resp_b\r\n"
                    "Content-Type: application/http\r\n\r\n"
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                    '{"d":{"Key":"Z1"}}\r\n'
                    "--resp_b--\r\n"
                )
                self.wfile.write(resp.encode())
                return
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"d":{"created":true}}')

        def do_PATCH(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            state["last_if_match"] = self.headers.get("If-Match", "")
            state["last_csrf"] = self.headers.get("X-CSRF-Token", "")
            self.send_response(204)
            self.send_header("ETag", 'W/"etag-2"')
            self.end_headers()

    srv, base_url = _start_server(Handler)
    try:
        # Production host refused
        with pytest.raises(PolicyViolation):
            ODataClient(ODataConfig(base_url="https://prod-s4.company.com", api_key="k"))

        # Missing API key raises clear error (BYOK, no silent mock)
        no_key_client = ODataClient(ODataConfig(base_url=base_url, auth_mode="api_key", api_key=""))
        with pytest.raises(ODataError):
            no_key_client.get_collection("/v4/items")

        # Paging + retry + ETag/CSRF + $batch
        client = ODataClient(
            ODataConfig(base_url=base_url, auth_mode="api_key", api_key="test-key", retry_backoff_s=0.01)
        )
        rows = client.get_collection("/v4/items", top=1, max_pages=3)
        assert [r["id"] for r in rows] == ["1", "2"]

        flaky_rows = client.get_collection("/flaky", top=1)
        assert flaky_rows == [{"ok": True}]
        assert state["flaky_calls"] == 2

        backend = ODataConfigBackend(client, sid="S4S", sap_client="100", state_dir=tmp_path)
        res = backend.apply_api_config("odata:/Items", "Z1", {"Desc": "New"}, {})
        assert res["saved"] is True
        assert state["last_if_match"] == 'W/"etag-1"'
        assert state["last_csrf"] == "csrf-tok-123"

        batch_res = client.execute_batch("/svc", [BatchSubRequest("GET", "Items('Z1')")])
        assert len(batch_res) == 1 and batch_res[0]["status_code"] == 200

        # OAuth2 client credentials
        oauth_client = ODataClient(
            ODataConfig(
                base_url=base_url,
                auth_mode="oauth2",
                oauth_token_url=f"{base_url}/oauth/token",
                oauth_client_id="cid",
                oauth_client_secret="csec",
            )
        )
        assert oauth_client.get_collection("/flaky", top=1) == [{"ok": True}]
        assert state["oauth_calls"] == 1

        # Hub master-data replication + PII masking
        rep = replicate_hub_master_data(client, output_dir=tmp_path / "rep", entities=["business_partner", "product"], top=2)
        assert rep["status"] == "ok"
        saved_bundle = json.loads(Path(rep["dataset_path"]).read_text(encoding="utf-8"))
        bp = saved_bundle["entities"]["business_partner"][0]
        assert bp["BusinessPartnerName"].startswith("MASKED_BUSINESS_PARTNER_")
        assert bp["EmailAddress"] == "[REDACTED_EMAIL]"
        assert bp["PhoneNumber"] == "[REDACTED_PHONE]"
    finally:
        srv.shutdown()


def test_http_adt_404_diff_and_production_host_refusal(tmp_path: Path):
    class AdtHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if "/source/main" in self.path and "zcl_new" in self.path:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not found")
                return
            if "/sap/bc/adt/discovery" in self.path:
                self.send_response(200)
                self.send_header("X-CSRF-Token", "adt-csrf")
                self.end_headers()
                self.wfile.write(b"<discovery/>")
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"CLASS zcl_exist DEFINITION. ENDCLASS.")

    srv, base_url = _start_server(AdtHandler)
    try:
        with pytest.raises(AdtHttpError):
            HttpAdtBackend("https://prd-abap.corp:44300", "100")

        adt = HttpAdtBackend(base_url, "001", username="DEVELOPER", password="pw")
        assert adt.health()["online"] is True

        pol = Policy(
            state_dir=tmp_path / "state",
            key_file=tmp_path / "state" / "k.key",
            packages_dir=tmp_path / "pkgs",
            max_mode="plan",
            sandboxes=[SandboxEntry(sid="S4S", client="001", adt_url=base_url)],
        )
        journal = Journal(pol.state_dir / "j.db")
        audit = AuditLog(pol.state_dir / "a.jsonl", secrets.token_bytes(32))
        code_svc = CodeService(pol, journal, audit, adt)
        diff_res = code_svc.diff("CLAS", "ZCL_NEW", "CLASS zcl_new DEFINITION. ENDCLASS.\n", None)
        assert diff_res["status"] == "ok"
        assert "+CLASS zcl_new DEFINITION." in diff_res["diff"]["data"]
    finally:
        srv.shutdown()


def test_windows_sapgui_backend_platform_and_policy_guards(tmp_path: Path):
    pol = Policy(
        state_dir=tmp_path / "state",
        key_file=tmp_path / "state" / "k.key",
        packages_dir=tmp_path / "pkgs",
        max_mode="change",
        sandboxes=[SandboxEntry(sid="S4S", client="100")],
    )
    if sys.platform != "win32":
        gui = WindowsSapGuiBackend(pol)
        assert gui.health()["online"] is False
        with pytest.raises(SapGuiPlatformError):
            gui.list_sessions()

    # Verify COM guard behavior with an injected fake COM object.
    class FakeChildren:
        def __init__(self, items: list[Any]):
            self._items = items
            self.Count = len(items)

        def __call__(self, idx: int) -> Any:
            return self._items[idx]

    class FakeCtrl:
        def __init__(self, cid: str, ctype: str, text: str = ""):
            self.Id = cid
            self.Type = ctype
            self.Text = text
            self.Selected = False
            self.Key = ""
            self.Children = FakeChildren([])

        def press(self) -> None:
            return

    class FakeWnd:
        def __init__(self, title: str, ctrls: dict[str, Any]):
            self.Text = title
            self.Children = FakeChildren(list(ctrls.values()))
            self._ctrls = ctrls
            self.sent_vkeys: list[int] = []

        def sendVKey(self, vkey: int) -> None:
            self.sent_vkeys.append(vkey)

    class FakeInfo:
        def __init__(self, sid: str, client: str, tcode: str = "OBB8", host: str = "s4s-sbx"):
            self.SystemName = sid
            self.Client = client
            self.Transaction = tcode
            self.ApplicationServer = host

    class FakeSbar:
        MessageType = "S"
        MessageId = "SV"
        MessageNumber = "000"
        Text = "Saved"

    class FakeSession:
        def __init__(self, sid: str, client: str, title: str):
            self.Info = FakeInfo(sid, client)
            self.fld = FakeCtrl("wnd[0]/usr/txtV_T052-ZTERM", "GuiTextField", "")
            self.del_btn = FakeCtrl("wnd[0]/tbar[1]/btn[14]", "GuiButton", "Delete")
            self.wnd0 = FakeWnd(title, {"fld": self.fld, "del": self.del_btn})
            self.sbar = FakeSbar()
            self.Children = FakeChildren([self.wnd0])

        def findById(self, cid: str) -> Any:
            if cid == "wnd[0]":
                return self.wnd0
            if cid == "wnd[0]/sbar":
                return self.sbar
            if cid == self.fld.Id:
                return self.fld
            if cid == self.del_btn.Id:
                return self.del_btn
            raise KeyError(cid)

        def StartTransaction(self, tcode: str) -> None:
            self.Info.Transaction = tcode

    class FakeCom:
        def __init__(self, sess: FakeSession):
            self._sess = sess

        def GetObject(self, name: str) -> Any:
            assert name == "SAPGUI"
            conn = type("Conn", (), {"Children": FakeChildren([self._sess])})()
            app = type("App", (), {"Children": FakeChildren([conn])})()
            return type("Auto", (), {"GetScriptingEngine": app})()

    sbx_sess = FakeSession("S4S", "100", "Change View Terms of Payment (S4S/100)")
    gui = WindowsSapGuiBackend(pol, com_module=FakeCom(sbx_sess))
    assert gui.health()["online"] is True
    gui.select_session("S4S", "100")
    with pytest.raises(PolicyViolation):
        gui.start_transaction("SE09", allow_leave=True)
    with pytest.raises(PolicyViolation):
        gui.execute_batch([{"action": "press", "target": sbx_sess.del_btn.Id}], allow_save=True)
    out = gui.execute_batch(
        [
            {"action": "set", "target": sbx_sess.fld.Id, "value": "Z045"},
            {"action": "key", "key": "save"},
        ],
        allow_save=True,
    )
    assert out["saved"] is True and sbx_sess.fld.Text == "Z045" and sbx_sess.wnd0.sent_vkeys == [11]


def test_llm_providers_schema_validation_and_ffmpeg_keyframes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(LlmConfigError):
        AnthropicProvider()
    with pytest.raises(LlmConfigError):
        OpenAIProvider()

    with pytest.raises(LlmResponseError):
        validate_json_schema({"root_cause": "invalid_enum"}, ROOT_CAUSE_SCHEMA)

    # Local stub server returning valid schema JSON for Anthropic & OpenAI endpoints.
    class LlmHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode())
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "/v1/messages" in self.path:
                text_req = json.dumps(payload)
                if "root_cause" in text_req:
                    ans = {
                        "root_cause": "config+code",
                        "confidence": 0.92,
                        "hypotheses": ["Z045 missing in T052"],
                        "recommended_fix_steps": ["Maintain Z045 in OBB8"],
                    }
                elif "recommended_approach" in text_req:
                    ans = {
                        "entries": [
                            {"object": "V_T052/Z060", "classification": "standard_config", "rationale": "Standard IMG"}
                        ],
                        "recommended_approach": "Configure OBB8 and add CDS extension.",
                        "risks": ["Transport sequencing"],
                    }
                else:
                    ans = {
                        "observed_sid": "PRD",
                        "observed_client": "100",
                        "frames": [
                            {
                                "timestamp_s": 0.0,
                                "tcode": "OBB8",
                                "screen_title": "OBB8",
                                "fields": {"ZTERM": "Z045"},
                                "statusbar": {"type": "E", "text": "Missing Z045"},
                            }
                        ],
                        "expected_behavior": "Z045 present",
                        "actual_behavior": "Missing Z045",
                        "suspected_objects": [{"kind": "config", "object": "V_T052", "key": "Z045"}],
                        "master_data_refs": [],
                    }
                self.wfile.write(json.dumps({"content": [{"type": "text", "text": json.dumps(ans)}]}).encode())
            else:
                ans = {
                    "entries": [{"object": "V_T052/Z060", "classification": "standard_config", "rationale": "IMG"}],
                    "recommended_approach": "Standard config",
                    "risks": [],
                }
                self.wfile.write(
                    json.dumps({"choices": [{"message": {"content": json.dumps(ans)}}]}).encode()
                )

    srv, base_url = _start_server(LlmHandler)
    try:
        anth = AnthropicProvider(api_key="test-anth-key", base_url=base_url)
        rc = reason_root_cause(anth, {"issue_id": "ISS-1"}, [])
        assert rc["root_cause"] == "config+code"

        oai = OpenAIProvider(api_key="test-oai-key", base_url=base_url)
        fg = reason_fit_gap(oai, {"title": "Net 60"}, [])
        validate_json_schema(fg, FIT_GAP_SCHEMA)
        assert fg["entries"][0]["classification"] == "standard_config"

        # Real ffmpeg keyframe extraction if ffmpeg is installed on the host.
        if shutil.which("ffmpeg"):
            mp4 = tmp_path / "sample.mp4"
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=blue:s=64x64:d=1",
                    "-pix_fmt",
                    "yuv420p",
                    str(mp4),
                ],
                check=True,
                capture_output=True,
            )
            frames = extract_keyframes_ffmpeg(mp4, tmp_path / "frames", fps=1.0, max_frames=2)
            assert len(frames) >= 1
            analyzer = LlmVideoAnalyzer(anth, fps=1.0, max_frames=2)
            raw = analyzer.analyze(mp4, transcript="Missing Z045")
            assert raw.observed_sid == "PRD" and len(raw.frames) == 1
    finally:
        srv.shutdown()


def test_tabpfn_module_pipeline_and_mcp_registration(tmp_path: Path):
    np = pytest.importorskip("numpy")

    class DeterministicLinearClf:
        """Unit-test-only classifier double to verify feature engineering & holdout plumbing without downloading weights."""

        def fit(self, x: Any, y: Any) -> DeterministicLinearClf:
            self.classes_ = np.unique(y)
            self._centroids = np.vstack([x[y == c].mean(axis=0) for c in self.classes_])
            return self

        def predict_proba(self, x: Any) -> Any:
            dists = np.linalg.norm(x[:, None, :] - self._centroids[None, :, :], axis=2) + 1e-6
            inv = 1.0 / dists
            return inv / inv.sum(axis=1, keepdims=True)

        def predict(self, x: Any) -> Any:
            return self.classes_[np.argmax(self.predict_proba(x), axis=1)]

    bundle = {
        "entities": {
            "business_partner": [
                {"BusinessPartner": "1", "Name": "MASKED_1", "Country": "US", "Email": "[REDACTED_EMAIL]"},
                {"BusinessPartner": "2", "Name": "MASKED_2", "Country": "DE", "Email": "[REDACTED_EMAIL]"},
                {"BusinessPartner": "3", "Name": "", "Country": "", "Email": "leak@corp.com"},
            ]
        }
    }
    ds_path = tmp_path / "hub-md.json"
    ds_path.write_text(json.dumps(bundle), encoding="utf-8")
    screen = screen_master_data(ds_path, classifier_factory=DeterministicLinearClf)
    assert screen["total_records"] == 3
    assert screen["flagged_count"] >= 1
    assert any("unmasked_email:Email" in f["issues"] for f in screen["flagged"])

    tri = triage_work_item(
        "Short dump in ZCL_PAYMENT_HELPER",
        "ST22 runtime error in ABAP class ZCL_PAYMENT_HELPER",
        module="ABAP",
        priority="critical",
        classifier_factory=DeterministicLinearClf,
    )
    assert tri["prediction"]["work_type"] in ("fix", "build")
    assert tri["prediction"]["area"] in ("config", "code", "extension")
    assert tri["holdout_report"]["total_rows"] >= 20

    # Verify all 3 new MCP tools are registered.
    pol = Policy(
        state_dir=tmp_path / "s",
        key_file=tmp_path / "s" / "k.key",
        packages_dir=tmp_path / "p",
        sandboxes=[SandboxEntry(sid="S4S", client="100")],
    )
    orch = SapOrchestrator(pol, signing_key=secrets.token_bytes(32))
    srv = McpStdioServer(orch)
    names = {t["name"] for t in srv.list_tools()}
    assert {
        "sap_odata_replicate_master_data",
        "sap_ml_screen_master_data",
        "sap_ml_triage",
    }.issubset(names)

    # Multi-entity Hub bundle (5 entities x 3 clean records = 15) must NOT flag clean records.
    hub_15 = {
        "entities": {
            "business_partner": [
                {
                    "__metadata": {"uri": "x"},
                    "BusinessPartner": f"BP{i}",
                    "BusinessPartnerCategory": "1",
                    "OrganizationBPName1": f"[REDACTED_NAME_{i}]",
                    "OptionalField1": "",
                    "OptionalField2": "",
                    "OptionalField3": "",
                    "to_BusinessPartnerAddress": {"__deferred": {"uri": "addr"}},
                }
                for i in range(3)
            ],
            "customer": [
                {
                    "__metadata": {"uri": "x"},
                    "Customer": f"C{i}",
                    "CustomerName": f"[REDACTED_NAME_{i}]",
                    "Country": "US",
                    "OptA": "",
                    "OptB": "",
                    "to_CustomerSalesArea": {"__deferred": {"uri": "sa"}},
                }
                for i in range(3)
            ],
            "supplier": [
                {"Supplier": f"S{i}", "SupplierName": f"[REDACTED_NAME_{i}]", "Country": "DE", "OptS": ""}
                for i in range(3)
            ],
            "product": [
                {"Product": f"P{i}", "ProductType": "FERT", "BaseUnit": "EA", "OptP": ""}
                for i in range(3)
            ],
            "sales_order": [
                {
                    "SalesOrder": f"SO{i}",
                    "SalesOrderType": "OR",
                    "SalesOrganization": "1710",
                    "TransactionCurrency": "USD",
                    "OptSO": "",
                }
                for i in range(3)
            ],
        }
    }
    hub_path = tmp_path / "hub-15.json"
    hub_path.write_text(json.dumps(hub_15), encoding="utf-8")
    clean_res = screen_master_data(hub_path, classifier_factory=DeterministicLinearClf)
    assert clean_res["total_records"] == 15
    assert clean_res["flagged_count"] == 0

    # Injecting 1 genuinely anomalous record should flag only that record.
    hub_15["entities"]["customer"].append(
        {
            "__metadata": {"uri": "x"},
            "Customer": "",
            "CustomerName": "",
            "Country": "",
            "OptA": "leak@example.com",
            "OptB": "",
        }
    )
    hub_path.write_text(json.dumps(hub_15), encoding="utf-8")
    anom_res = screen_master_data(hub_path, classifier_factory=DeterministicLinearClf)
    assert anom_res["total_records"] == 16
    assert anom_res["flagged_count"] == 1
    assert anom_res["flagged"][0]["entity"] == "customer"
    assert anom_res["flagged"][0]["record_index"] == 3

    # Simulated TabPFNLicenseError must raise MlRuntimeError mentioning TABPFN_TOKEN.
    class TabPFNLicenseError(Exception):
        pass

    class GatedTabPFN:
        def fit(self, x: Any, y: Any) -> Any:
            raise TabPFNLicenseError("Prior Labs license token required")

    with pytest.raises(MlRuntimeError, match="TABPFN_TOKEN"):
        screen_master_data(hub_path, classifier_factory=GatedTabPFN)


def test_default_llm_models_and_env_override(monkeypatch: pytest.MonkeyPatch):
    assert DEFAULT_ANTHROPIC_MODEL == "claude-sonnet-5-5"
    assert DEFAULT_OPENAI_MODEL == "gpt-4o-mini"
    monkeypatch.delenv("SAPCC_LLM_MODEL", raising=False)
    p = AnthropicProvider(api_key="test-key")
    assert p.model == "claude-sonnet-5-5"
    monkeypatch.setenv("SAPCC_LLM_MODEL", "claude-opus-5-5")
    p2 = AnthropicProvider(api_key="test-key")
    assert p2.model == "claude-opus-5-5"
