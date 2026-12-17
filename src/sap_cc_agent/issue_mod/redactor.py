"""Deterministic PII & sensitive-value redaction for screen recordings and issue records."""

from __future__ import annotations

import re
from typing import Any

from .analyzer import RawRecordingAnalysis

_PII_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[REDACTED_IBAN]"),
    ("tax_id", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_TAX_ID]"),
    ("phone", re.compile(r"(?:\+\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b"), "[REDACTED_PHONE]"),
    ("card", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"), "[REDACTED_CARD]"),
)


def redact_text(text: str, counts: dict[str, int]) -> str:
    out = text
    for name, pattern, token in _PII_RULES:
        out, n = pattern.subn(token, out)
        if n:
            counts[name] = counts.get(name, 0) + n
    return out


_SENSITIVE_NAME_KEYS = frozenset(
    {
        "NAME1",
        "NAME",
        "CUSTOMER_NAME",
        "VENDOR_NAME",
        "BUSINESSPARTNERNAME",
        "BUSINESSPARTNERFULLNAME",
        "ORGANIZATIONBPNAME1",
        "ORGANIZATIONBPNAME2",
        "FIRSTNAME",
        "LASTNAME",
        "CUSTOMERNAME",
        "CUSTOMERFULLNAME",
        "SUPPLIERNAME",
        "SUPPLIERFULLNAME",
        "PERSONFULLNAME",
    }
)
_SENSITIVE_ID_KEYS = frozenset(
    {
        "LIFNR",
        "KUNNR",
        "MATNR",
        "PERNR",
        "TAXNUMBER1",
        "TAXNUMBER2",
        "BPTAXNUMBER",
        "VATREGISTRATION",
    }
)


def redact_record(
    record: dict[str, Any],
    *,
    entity: str,
    index: int,
    counts: dict[str, int],
) -> dict[str, Any]:
    """Mask PII fields in an arbitrary SAP OData/master-data record dictionary."""
    masked: dict[str, Any] = {}
    for key, val in record.items():
        if key.startswith("__"):
            continue
        upper_key = key.upper()
        if isinstance(val, dict):
            masked[key] = redact_record(val, entity=entity, index=index, counts=counts)
        elif isinstance(val, list):
            masked[key] = [
                redact_record(item, entity=entity, index=index, counts=counts)
                if isinstance(item, dict)
                else redact_text(str(item), counts)
                for item in val
            ]
        elif val is None or isinstance(val, (bool, int, float)):
            masked[key] = val
        elif upper_key in _SENSITIVE_NAME_KEYS:
            masked[key] = f"MASKED_{entity.upper()}_{index:03d}"
            counts["name"] = counts.get("name", 0) + 1
        elif upper_key in _SENSITIVE_ID_KEYS:
            masked[key] = f"MASKED_ID_{index:03d}"
            counts["source_id"] = counts.get("source_id", 0) + 1
        elif "EMAIL" in upper_key or "SMTP" in upper_key:
            masked[key] = "[REDACTED_EMAIL]"
            counts["email"] = counts.get("email", 0) + 1
        elif "PHONE" in upper_key or "TEL" in upper_key or "FAX" in upper_key:
            masked[key] = "[REDACTED_PHONE]"
            counts["phone"] = counts.get("phone", 0) + 1
        elif "IBAN" in upper_key or "BANKACCOUNT" in upper_key:
            masked[key] = "[REDACTED_IBAN]"
            counts["iban"] = counts.get("iban", 0) + 1
        else:
            masked[key] = redact_text(str(val), counts)
    return masked


def redact_analysis(raw: RawRecordingAnalysis) -> tuple[dict[str, Any], dict[str, int]]:
    """Redact all PII from frames, transcript, and master-data refs before downstream use."""
    counts: dict[str, int] = {}
    name_replacements: list[tuple[str, str]] = []
    masked_master_data = []
    for idx, md in enumerate(raw.master_data_refs, 1):
        masked_id = md.get("masked_id") or f"MASK_{idx:02d}"
        src_id = str(md.get("source_id", "")).strip()
        if src_id:
            name_replacements.append((src_id, masked_id))
        masked_fields = {}
        for k, v in (md.get("fields") or {}).items():
            if k.upper() in ("NAME1", "NAME", "CUSTOMER_NAME", "VENDOR_NAME"):
                mask = f"MASKED_{md.get('entity', 'ENTITY')}_{idx:02d}"
                if str(v).strip():
                    name_replacements.append((str(v), mask))
                masked_fields[k] = mask
                counts["name"] = counts.get("name", 0) + 1
            elif k.upper() in ("LIFNR", "KUNNR", "MATNR", "PERNR"):
                if str(v).strip():
                    name_replacements.append((str(v), masked_id))
                masked_fields[k] = masked_id
                counts["source_id"] = counts.get("source_id", 0) + 1
            else:
                masked_fields[k] = redact_text(str(v), counts)
        masked_master_data.append(
            {
                "entity": md.get("entity", "MASTER_DATA"),
                "masked_id": masked_id,
                "fields": masked_fields,
            }
        )

    def _clean(val: str) -> str:
        out = redact_text(val, counts)
        for raw_name, mask in name_replacements:
            if raw_name in out:
                out = out.replace(raw_name, mask)
                counts["name"] = counts.get("name", 0) + 1
        return out

    redacted_frames = []
    for f in raw.frames:
        redacted_frames.append(
            {
                "timestamp_s": f.timestamp_s,
                "tcode": f.tcode,
                "screen_title": _clean(f.screen_title),
                "fields": {k: _clean(str(v)) for k, v in f.fields.items()},
                "statusbar": {k: _clean(str(v)) for k, v in f.statusbar.items()},
                "dump_id": f.dump_id,
            }
        )

    record = {
        "recording_path": raw.recording_path,
        "observed_source_sid": raw.observed_sid,
        "observed_source_client": raw.observed_client,
        "production_access_blocked": True,
        "frames": redacted_frames,
        "transcript": _clean(raw.transcript),
        "expected": _clean(raw.expected_behavior),
        "actual": _clean(raw.actual_behavior),
        "suspected_objects": raw.suspected_objects,
        "master_data_needed": masked_master_data,
    }
    return record, counts
