"""Live integration tests against SAP Business Accelerator Hub OData sandbox.

Runs in CI and locally whenever SAP_API_KEY is set; skips cleanly otherwise.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from sap_cc_agent.config_mod.odata_backend import (
    DEFAULT_HUB_BASE_URL,
    ODataClient,
    ODataConfig,
    replicate_hub_master_data,
)

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not os.environ.get("SAP_API_KEY"),
        reason="SAP_API_KEY not set; export your SAP Business Accelerator Hub API key to run live OData tests.",
    ),
]


def test_live_hub_master_data_replication(tmp_path: Path):
    client = ODataClient(
        ODataConfig(
            base_url=os.environ.get("SAP_ODATA_BASE_URL", DEFAULT_HUB_BASE_URL),
            auth_mode="api_key",
            api_key=os.environ["SAP_API_KEY"],
        )
    )
    res = replicate_hub_master_data(
        client,
        output_dir=tmp_path / "replicated",
        entities=["business_partner", "customer", "supplier", "product", "sales_order"],
        top=2,
    )
    assert res["status"] == "ok", f"Hub replication failed: {res}"
    assert sum(res["record_counts"].values()) > 0
    saved = json.loads(Path(res["dataset_path"]).read_text(encoding="utf-8"))
    assert saved["dataset_id"] == res["dataset_id"]
