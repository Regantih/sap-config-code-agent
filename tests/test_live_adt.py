"""Live integration tests against a real SAP ADT REST server (Docker ABAP Trial / BTP ABAP / S/4 sandbox).

Runs whenever SAP_ADT_URL, SAP_ADT_USER, and SAP_ADT_PASSWORD are set; skips cleanly otherwise.
"""

from __future__ import annotations

import os

import pytest

from sap_cc_agent.code_mod.adt_http import HttpAdtBackend

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not (
            os.environ.get("SAP_ADT_URL")
            and (os.environ.get("SAP_ADT_USER") or os.environ.get("SAP_ADT_BEARER_TOKEN"))
        ),
        reason="no ABAP system available until SAP trials return in 2027 (set SAP_ADT_URL + credentials for BYO ABAP)",
    ),
]


def test_live_adt_discovery_and_search():
    verify_ssl = os.environ.get("SAP_ADT_VERIFY_SSL", "true").lower() not in ("0", "false", "no")
    adt = HttpAdtBackend(
        base_url=os.environ["SAP_ADT_URL"],
        client=os.environ.get("SAP_ADT_CLIENT", "001"),
        username=os.environ.get("SAP_ADT_USER", ""),
        password=os.environ.get("SAP_ADT_PASSWORD", ""),
        bearer_token=os.environ.get("SAP_ADT_BEARER_TOKEN", ""),
        verify_ssl=verify_ssl,
    )
    health = adt.health()
    assert health["online"] is True
    results = adt.search_objects("CL_ABAP*", object_type="CLAS")
    assert isinstance(results, list)
