"""Live ABAP Cloud codegen integration test.

Runs ONLY when ANTHROPIC_API_KEY is explicitly set in the local environment.
Do NOT add ANTHROPIC_API_KEY to CI secrets; this test skips cleanly when absent.
"""
from __future__ import annotations

import os

import pytest

from sap_cc_agent.llm.codegen import generate_abap_code
from sap_cc_agent.llm.provider import AnthropicProvider


@pytest.mark.live
def test_live_anthropic_abap_codegen_z060_cds() -> None:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        pytest.skip("ANTHROPIC_API_KEY not set — skipping live ABAP Cloud codegen test")

    provider = AnthropicProvider()
    artifact = generate_abap_code(
        provider,
        {
            "object": "DDLS:ZI_PAYMENT_TERM_EXT",
            "object_type": "DDLS",
            "object_name": "ZI_PAYMENT_TERM_EXT",
            "classification": "extension",
            "requirement": (
                "Create ABAP Cloud CDS view entity ZI_PAYMENT_TERM_EXT exposing payment term Z060 "
                "net payment days using only C1-released CDS views (I_PaymentTerms) and an ABAP Unit test class."
            ),
        },
        allowed_namespaces=("Z", "Y"),
    )
    assert artifact["object_type"] in ("DDLS", "CLAS", "BDEF")
    assert artifact["object_name"].startswith(("Z", "Y"))
    assert artifact["unit_test_class_name"].startswith(("Z", "Y"))
    assert artifact["compiled"] is False
    assert artifact["source"].strip()
    assert artifact["unit_test_source"].strip()
