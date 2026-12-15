#!/usr/bin/env bash
# Real end-to-end walkthrough against live SAP endpoints & real models (v1.1).
# Bring your own keys via environment variables (no keys are stored in this repo):
#   Required: SAP_API_KEY (SAP Business Accelerator Hub sandbox: https://api.sap.com)
#   Optional: ANTHROPIC_API_KEY (or OPENAI_API_KEY) for real LLM fit-gap/root-cause
#   Optional: SAP_ADT_URL, SAP_ADT_USER, SAP_ADT_PASSWORD, SAP_ADT_CLIENT for real ABAP ADT
#   Optional: pip install -e ".[ml]" for real TabPFN master-data screening & ticket triage
set -euo pipefail

if [[ -z "${SAP_API_KEY:-}" ]]; then
  echo "ERROR: SAP_API_KEY is not set." >&2
  echo "Get a free SAP Business Accelerator Hub API key at https://api.sap.com (Profile -> Show API Key)," >&2
  echo "then run: export SAP_API_KEY='<your-key>' && bash scripts/real_walkthrough.sh" >&2
  exit 1
fi

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

python3 - "$TMP_WORK" <<'PY'
import os
import sys
from pathlib import Path

from sap_cc_agent.code_mod.adt_http import HttpAdtBackend
from sap_cc_agent.config_mod.odata_backend import (
    DEFAULT_HUB_BASE_URL,
    ODataClient,
    ODataConfig,
    replicate_hub_master_data,
)
from sap_cc_agent.llm.provider import LlmConfigError, build_llm_provider
from sap_cc_agent.llm.reasoning import reason_fit_gap
from sap_cc_agent.ml.tabpfn_service import (
    MlDependencyError,
    MlRuntimeError,
    screen_master_data,
    triage_work_item,
)

work_dir = Path(sys.argv[1])

print("========================================================================")
print("STEP 1: REAL ODATA MASTER-DATA REPLICATION (SAP Business Accelerator Hub)")
print("========================================================================")
client = ODataClient(
    ODataConfig(
        base_url=os.environ.get("SAP_ODATA_BASE_URL", DEFAULT_HUB_BASE_URL),
        auth_mode="api_key",
        api_key=os.environ["SAP_API_KEY"],
    )
)
rep = replicate_hub_master_data(client, output_dir=work_dir / "replicated", top=3)
print(f"  Dataset: {rep['dataset_id']} -> {rep['dataset_path']}")
print(f"  Record counts: {rep['record_counts']}")
print(f"  PII redactions applied: {rep['pii_redactions']}")
if rep["errors"]:
    print(f"  Entity warnings: {rep['errors']}")
if not rep["record_counts"]:
    raise SystemExit("Hub replication returned 0 entities.")

print("")
print("========================================================================")
print("STEP 2: REAL TABPFN ML SCREENING & WORK-ITEM TRIAGE ([ml] extra)")
print("========================================================================")
try:
    screen = screen_master_data(rep["dataset_path"])
    print(f"  Master-data screen ({screen['model']}): {screen['total_records']} records, {screen['flagged_count']} flagged")
    triage = triage_work_item(
        "Add Net 60 payment term Z060 with CDS view ZI_PAYMENT_TERM_EXT",
        "Configure Z060 in OBB8 and expose net days in Fiori CDS extension ZI_PAYMENT_TERM_EXT",
        module="FI",
        priority="medium",
    )
    print(f"  Triage prediction: {triage['prediction']}")
    print(f"  Holdout accuracy: {triage['holdout_report']}")
except MlRuntimeError as exc:
    print(f"  SKIPPED (TabPFN weights/license): {exc}")
except MlDependencyError as exc:
    print(f"  SKIPPED (install optional extra): {exc}")

print("")
print("========================================================================")
print("STEP 3: REAL LLM FIT-GAP REASONING (ANTHROPIC_API_KEY / OPENAI_API_KEY)")
print("========================================================================")
provider_name = "openai" if (os.environ.get("OPENAI_API_KEY") and not os.environ.get("ANTHROPIC_API_KEY")) else "anthropic"
try:
    provider = build_llm_provider(provider_name)
    fg = reason_fit_gap(
        provider,
        {
            "title": "Add Net 60 payment term Z060 and Fiori CDS extension",
            "requirement": "Maintain Z060 in OBB8 (V_T052) and expose net days in DDLS ZI_PAYMENT_TERM_EXT.",
            "suspected_objects": [
                {"kind": "config", "object": "V_T052", "key": "Z060", "transaction": "OBB8"},
                {"kind": "code", "object_type": "DDLS", "object_name": "ZI_PAYMENT_TERM_EXT"},
            ],
        },
        conflicts=[],
    )
    print(f"  Provider: {provider.name} ({provider.model})")
    print(f"  Recommended approach: {fg['recommended_approach']}")
    for entry in fg["entries"]:
        print(f"    - {entry['object']}: {entry['classification']} ({entry['rationale']})")
except LlmConfigError as exc:
    print(f"  SKIPPED (bring your own LLM key): {exc}")

print("")
print("========================================================================")
print("STEP 4: REAL ABAP ADT REST CHECK (SAP_ADT_URL)")
print("========================================================================")
adt_url = os.environ.get("SAP_ADT_URL", "")
if not adt_url:
    print("  SKIPPED: SAP_ADT_URL is not set. See docs/REAL_SYSTEM.md to stand up ABAP Platform Trial.")
else:
    verify_ssl = os.environ.get("SAP_ADT_VERIFY_SSL", "true").lower() not in ("0", "false", "no")
    adt = HttpAdtBackend(
        base_url=adt_url,
        client=os.environ.get("SAP_ADT_CLIENT", "001"),
        username=os.environ.get("SAP_ADT_USER", "DEVELOPER"),
        password=os.environ.get("SAP_ADT_PASSWORD", ""),
        bearer_token=os.environ.get("SAP_ADT_BEARER_TOKEN", ""),
        verify_ssl=verify_ssl,
    )
    health = adt.health()
    print(f"  ADT discovery health: {health}")
    hits = adt.search_objects("Z*", object_type="CLAS")
    print(f"  ADT quickSearch Z* classes: {len(hits)} found")
PY
