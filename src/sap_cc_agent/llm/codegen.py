"""Real LLM-backed ABAP Cloud code generation, revision, and Clean Core static linting.

Generates ABAP Cloud source (CLAS, DDLS CDS view entity, or BDEF behavior) plus an
ABAP Unit test class from a fit-gap item classified as `custom_code` or `extension`.
Uses the configured real LLM provider (Anthropic default `claude-sonnet-5-5`, OpenAI optional)
and validates every response against a strict JSON schema.
"""

from __future__ import annotations

import re
from typing import Any

from ..core.policy import PolicyViolation
from .provider import DEFAULT_CODEGEN_MAX_TOKENS, LlmProvider

ALLOWED_CODEGEN_CLASSIFICATIONS = frozenset({"custom_code", "extension"})
ALLOWED_CODEGEN_OBJECT_TYPES = frozenset({"CLAS", "DDLS", "BDEF"})

ABAP_CODEGEN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "object_type",
        "object_name",
        "description",
        "source",
        "unit_test_class_name",
        "unit_test_source",
        "released_apis_used",
        "clean_core_notes",
    ],
    "properties": {
        "object_type": {"type": "string", "enum": ["CLAS", "DDLS", "BDEF"]},
        "object_name": {"type": "string"},
        "description": {"type": "string"},
        "source": {"type": "string"},
        "unit_test_class_name": {"type": "string"},
        "unit_test_source": {"type": "string"},
        "released_apis_used": {"type": "array", "items": {"type": "string"}},
        "clean_core_notes": {"type": "string"},
    },
}

_FORBIDDEN_STATEMENT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("FORBIDDEN_EXEC_SQL", re.compile(r"\bEXEC\s+SQL\b", re.IGNORECASE), "Native EXEC SQL is forbidden in ABAP Cloud."),
    ("FORBIDDEN_CALL_TRANSACTION", re.compile(r"\bCALL\s+TRANSACTION\b", re.IGNORECASE), "CALL TRANSACTION is forbidden in ABAP Cloud."),
    ("FORBIDDEN_SUBMIT", re.compile(r"\bSUBMIT\s+[A-Z0-9_/]+", re.IGNORECASE), "SUBMIT report execution is forbidden in ABAP Cloud."),
    ("FORBIDDEN_SYSTEM_CALL", re.compile(r"\bSYSTEM-CALL\b", re.IGNORECASE), "SYSTEM-CALL is forbidden in ABAP Cloud."),
    ("FORBIDDEN_GENERATE_POOL", re.compile(r"\bGENERATE\s+SUBROUTINE\s+POOL\b", re.IGNORECASE), "Dynamic subroutine pool generation is forbidden in ABAP Cloud."),
    ("FORBIDDEN_INSERT_REPORT", re.compile(r"\b(?:INSERT|DELETE)\s+REPORT\b", re.IGNORECASE), "Dynamic report modification is forbidden in ABAP Cloud."),
    ("FORBIDDEN_OPEN_DATASET", re.compile(r"\b(?:OPEN|READ|CLOSE)\s+DATASET\b", re.IGNORECASE), "OS file I/O (DATASET) is forbidden in ABAP Cloud."),
    ("FORBIDDEN_RFC_DEST", re.compile(r"\bCALL\s+FUNCTION\b[^.\n]*\bDESTINATION\b", re.IGNORECASE), "Classic RFC CALL FUNCTION ... DESTINATION is forbidden; use released communication APIs."),
)

# Classic SAP tables and non-released APIs that violate S/4HANA Clean Core (C1 release contract).
UNRELEASED_SAP_OBJECTS: tuple[str, ...] = (
    "BSEG",
    "BKPF",
    "VBAK",
    "VBAP",
    "LIKP",
    "LIPS",
    "VBRK",
    "VBRP",
    "KNA1",
    "KNB1",
    "LFA1",
    "LFB1",
    "MARA",
    "MARC",
    "MARD",
    "EKKO",
    "EKPO",
    "T052",
    "T001",
    "USR02",
    "CL_GUI_FRONTEND_SERVICES",
    "CL_GUI_ALV_GRID",
    "WS_DOWNLOAD",
    "GUI_DOWNLOAD",
    "GUI_UPLOAD",
    "SO_NEW_DOCUMENT_SEND_API1",
    "BAPI_SALESORDER_CREATEFROMDAT2",
    "RFC_READ_TABLE",
)

_UNRELEASED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (obj, re.compile(rf"\b{re.escape(obj)}\b", re.IGNORECASE))
    for obj in UNRELEASED_SAP_OBJECTS
)

_ABAP_NAME_RE = re.compile(r"^(/[A-Z0-9_]{1,10}/)?[A-Z][A-Z0-9_]{1,39}$")


def _strip_comments(source: str, object_type: str) -> str:
    """Remove ABAP/CDS/BDEF comments so static lint inspects executable code only."""
    cleaned = source
    if object_type in ("DDLS", "BDEF"):
        cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
        lines = [re.sub(r"//.*$", "", line) for line in cleaned.splitlines()]
        return "\n".join(lines)
    out_lines: list[str] = []
    for line in cleaned.splitlines():
        if line.startswith("*"):
            continue
        out_lines.append(line.split('"', 1)[0])
    return "\n".join(out_lines)


def _check_customer_namespace(name: str, allowed_namespaces: tuple[str, ...] | list[str]) -> str:
    norm = (name or "").strip().upper()
    if not _ABAP_NAME_RE.fullmatch(norm):
        raise PolicyViolation("INVALID_OBJECT_NAME", f"Invalid ABAP object name '{name}'.")
    if norm.startswith("SAP"):
        raise PolicyViolation(
            "STANDARD_SAP_OBJECT",
            f"Generated object '{norm}' cannot target standard SAP namespace.",
            halt=True,
        )
    if not any(norm.startswith(ns.upper()) for ns in allowed_namespaces):
        raise PolicyViolation(
            "NAMESPACE_NOT_ALLOWED",
            f"Generated object '{norm}' is outside allowed customer namespaces {list(allowed_namespaces)}.",
            halt=True,
        )
    return norm


def lint_abap_cloud_source(
    object_type: str,
    object_name: str,
    source: str,
    *,
    unit_test_class_name: str = "",
    unit_test_source: str = "",
    allowed_namespaces: tuple[str, ...] | list[str] = ("Z", "Y"),
) -> dict[str, Any]:
    """Run offline Clean Core static lint on generated ABAP Cloud source and ABAP Unit tests.

    Clearly marks output as `compiled: False` — static lint never substitutes for real ADT compilation.
    """
    otype = (object_type or "").strip().upper()
    oname = (object_name or "").strip().upper()
    findings: list[dict[str, str]] = []

    if otype not in ALLOWED_CODEGEN_OBJECT_TYPES:
        findings.append(
            {
                "rule": "UNSUPPORTED_OBJECT_TYPE",
                "severity": "error",
                "message": f"Object type '{otype}' is not in {sorted(ALLOWED_CODEGEN_OBJECT_TYPES)}.",
            }
        )

    if not _ABAP_NAME_RE.fullmatch(oname) or oname.startswith("SAP") or not any(
        oname.startswith(ns.upper()) for ns in allowed_namespaces
    ):
        findings.append(
            {
                "rule": "NAMESPACE_VIOLATION",
                "severity": "error",
                "message": f"Object '{oname}' must be in allowed customer namespaces {list(allowed_namespaces)}.",
            }
        )

    if unit_test_class_name:
        tname = unit_test_class_name.strip().upper()
        if not _ABAP_NAME_RE.fullmatch(tname) or tname.startswith("SAP") or not any(
            tname.startswith(ns.upper()) for ns in allowed_namespaces
        ):
            findings.append(
                {
                    "rule": "UNIT_TEST_NAMESPACE_VIOLATION",
                    "severity": "error",
                    "message": f"Unit test class '{tname}' must be in allowed namespaces {list(allowed_namespaces)}.",
                }
            )

    if not source.strip():
        findings.append({"rule": "EMPTY_SOURCE", "severity": "error", "message": "Generated source is empty."})

    code_body = _strip_comments(source, otype)
    test_body = _strip_comments(unit_test_source, "CLAS") if unit_test_source else ""

    for label, body in (("source", code_body), ("unit_test_source", test_body)):
        if not body:
            continue
        for rule_id, pat, msg in _FORBIDDEN_STATEMENT_RULES:
            if pat.search(body):
                findings.append({"rule": rule_id, "severity": "error", "message": f"[{label}] {msg}"})
        for obj_name, obj_pat in _UNRELEASED_PATTERNS:
            if obj_pat.search(body):
                findings.append(
                    {
                        "rule": "UNRELEASED_SAP_OBJECT",
                        "severity": "error",
                        "message": f"[{label}] References unreleased classic SAP object '{obj_name}'; use C1-released ABAP Cloud APIs/CDS views instead.",
                    }
                )

    # Basic structural sanity checks (not a compiler).
    low_code = code_body.lower()
    if otype == "CLAS" and "class " not in low_code:
        findings.append({"rule": "MISSING_CLASS_DEF", "severity": "error", "message": "CLAS source must declare a CLASS."})
    if otype == "DDLS" and "view entity" not in low_code:
        findings.append(
            {
                "rule": "MISSING_CDS_VIEW_ENTITY",
                "severity": "error",
                "message": "DDLS source must use ABAP Cloud 'define view entity' or 'extend view entity' (not classic DDIC define view).",
            }
        )
    if otype == "BDEF" and not any(k in low_code for k in ("managed", "unmanaged", "extension", "projection")):
        findings.append(
            {"rule": "MISSING_BDEF_HEADER", "severity": "error", "message": "BDEF source must declare a valid RAP behavior header."}
        )
    if unit_test_source and "for testing" not in test_body.lower():
        findings.append(
            {
                "rule": "MISSING_FOR_TESTING",
                "severity": "error",
                "message": "ABAP Unit test class must include 'FOR TESTING'.",
            }
        )

    errors = [f for f in findings if f["severity"] == "error"]
    return {
        "passed": len(errors) == 0,
        "compiled": False,
        "verification_status": "not_compiled_static_lint_only",
        "note": "Local Clean Core static lint only — NOT compiled against an ABAP system.",
        "finding_count": len(findings),
        "findings": findings,
    }


def _build_codegen_system_prompt(allowed_namespaces: tuple[str, ...] | list[str]) -> str:
    ns_list = ", ".join(allowed_namespaces)
    return (
        "You are a senior SAP S/4HANA ABAP Cloud (Clean Core) architect. "
        "Generate production-quality ABAP Cloud source code plus an ABAP Unit test class "
        "for the requested fit-gap item (custom_code or extension). "
        f"Rules: (1) Object names and unit test class names MUST start with one of the customer namespaces: [{ns_list}]. "
        "(2) Use ONLY C1-released ABAP Cloud APIs and released CDS views (e.g. I_PaymentTerms, I_PaymentTermsText, "
        "I_BusinessPartner, I_Product, I_SalesOrder, CL_ABAP_UNIT_ASSERT, CL_CDS_TEST_ENVIRONMENT). "
        "(3) NEVER reference classic unreleased tables (T052, BSEG, BKPF, VBAK, VBAP, KNA1, LFA1, MARA, etc.) "
        "or classic forbidden statements (EXEC SQL, CALL TRANSACTION, SUBMIT, OPEN DATASET, SYSTEM-CALL, GUI_DOWNLOAD). "
        "(4) For DDLS, use 'define view entity' or 'extend view entity' (ABAP Cloud CDS view entity syntax). "
        "(5) The ABAP Unit test class MUST include 'FOR TESTING' and meaningful assertions using CL_ABAP_UNIT_ASSERT. "
        "Return ONLY valid JSON matching the required schema."
    )


def generate_abap_code(
    provider: LlmProvider,
    fit_gap_item: dict[str, Any],
    *,
    allowed_namespaces: tuple[str, ...] | list[str] = ("Z", "Y"),
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate ABAP Cloud source + ABAP Unit test class for a `custom_code` or `extension` fit-gap item."""
    classification = str(fit_gap_item.get("classification", "")).strip().lower()
    if classification not in ALLOWED_CODEGEN_CLASSIFICATIONS:
        raise ValueError(
            f"ABAP code generation only applies to fit-gap items with classification in "
            f"{sorted(ALLOWED_CODEGEN_CLASSIFICATIONS)}; got '{classification}'."
        )

    payload = {
        "fit_gap_item": fit_gap_item,
        "allowed_abap_namespaces": list(allowed_namespaces),
        "context": context or {},
        "required_schema": ABAP_CODEGEN_SCHEMA,
    }
    raw = provider.complete_json(
        system_prompt=_build_codegen_system_prompt(allowed_namespaces),
        user_payload=payload,
        schema=ABAP_CODEGEN_SCHEMA,
        provenance="sap_fit_gap_codegen",
        max_tokens=DEFAULT_CODEGEN_MAX_TOKENS,
    )

    otype = str(raw["object_type"]).strip().upper()
    oname = _check_customer_namespace(str(raw["object_name"]), allowed_namespaces)
    tname = _check_customer_namespace(str(raw["unit_test_class_name"]), allowed_namespaces)
    source = str(raw["source"])
    unit_test_source = str(raw["unit_test_source"])

    lint = lint_abap_cloud_source(
        otype,
        oname,
        source,
        unit_test_class_name=tname,
        unit_test_source=unit_test_source,
        allowed_namespaces=allowed_namespaces,
    )
    return {
        "object_type": otype,
        "object_name": oname,
        "description": str(raw["description"]),
        "source": source,
        "unit_test_class_name": tname,
        "unit_test_source": unit_test_source,
        "released_apis_used": [str(a) for a in raw["released_apis_used"]],
        "clean_core_notes": str(raw["clean_core_notes"]),
        "provider": provider.name,
        "model": provider.model,
        "compiled": False,
        "static_lint": lint,
    }


def revise_abap_code(
    provider: LlmProvider,
    previous_artifact: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    allowed_namespaces: tuple[str, ...] | list[str] = ("Z", "Y"),
    iteration: int = 1,
) -> dict[str, Any]:
    """Feed syntax, ATC, ABAP Unit, or Clean Core static-lint findings back to the LLM to revise the code."""
    payload = {
        "iteration": iteration,
        "previous_artifact": {
            "object_type": previous_artifact["object_type"],
            "object_name": previous_artifact["object_name"],
            "description": previous_artifact.get("description", ""),
            "source": previous_artifact["source"],
            "unit_test_class_name": previous_artifact["unit_test_class_name"],
            "unit_test_source": previous_artifact["unit_test_source"],
        },
        "findings_to_fix": findings,
        "allowed_abap_namespaces": list(allowed_namespaces),
        "required_schema": ABAP_CODEGEN_SCHEMA,
    }
    raw = provider.complete_json(
        system_prompt=(
            _build_codegen_system_prompt(allowed_namespaces)
            + " Fix EVERY finding in findings_to_fix while keeping the same object_type, object_name, and unit_test_class_name."
        ),
        user_payload=payload,
        schema=ABAP_CODEGEN_SCHEMA,
        provenance="sap_codegen_revision",
        max_tokens=DEFAULT_CODEGEN_MAX_TOKENS,
    )

    otype = str(raw["object_type"]).strip().upper()
    oname = _check_customer_namespace(str(raw["object_name"]), allowed_namespaces)
    tname = _check_customer_namespace(str(raw["unit_test_class_name"]), allowed_namespaces)
    source = str(raw["source"])
    unit_test_source = str(raw["unit_test_source"])

    lint = lint_abap_cloud_source(
        otype,
        oname,
        source,
        unit_test_class_name=tname,
        unit_test_source=unit_test_source,
        allowed_namespaces=allowed_namespaces,
    )
    return {
        "object_type": otype,
        "object_name": oname,
        "description": str(raw["description"]),
        "source": source,
        "unit_test_class_name": tname,
        "unit_test_source": unit_test_source,
        "released_apis_used": [str(a) for a in raw["released_apis_used"]],
        "clean_core_notes": str(raw["clean_core_notes"]),
        "provider": provider.name,
        "model": provider.model,
        "compiled": False,
        "static_lint": lint,
    }
