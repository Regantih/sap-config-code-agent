"""Pluggable video/frame/OCR/transcript analyzer interface + deterministic offline mock."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class SampledFrame:
    timestamp_s: float
    tcode: str
    screen_title: str
    fields: dict[str, str] = field(default_factory=lambda: {})
    statusbar: dict[str, str] = field(default_factory=dict)
    dump_id: str | None = None


@dataclass
class RawRecordingAnalysis:
    recording_path: str
    observed_sid: str
    observed_client: str
    frames: list[SampledFrame]
    transcript: str
    expected_behavior: str
    actual_behavior: str
    suspected_objects: list[dict[str, str]]
    master_data_refs: list[dict[str, Any]]


class VideoAnalyzer(Protocol):
    def analyze(self, recording_path: Path, transcript: str | None = None) -> RawRecordingAnalysis: ...


class MockVideoAnalyzer:
    """Deterministic analyzer using either a JSON frame-set file or a built-in SAP production fixture.

    Requires zero paid APIs and no external video codecs so CI runs completely offline.
    """

    def analyze(self, recording_path: Path, transcript: str | None = None) -> RawRecordingAnalysis:
        path = Path(recording_path)
        if path.exists() and path.suffix.lower() == ".json":
            raw = json.loads(path.read_text(encoding="utf-8"))
            frames = [SampledFrame(**f) for f in raw.get("frames", [])]
            return RawRecordingAnalysis(
                recording_path=str(path),
                observed_sid=str(raw.get("observed_sid", "PRD")),
                observed_client=str(raw.get("observed_client", "100")),
                frames=frames,
                transcript=transcript if transcript is not None else str(raw.get("transcript", "")),
                expected_behavior=str(raw.get("expected_behavior", "")),
                actual_behavior=str(raw.get("actual_behavior", "")),
                suspected_objects=list(raw.get("suspected_objects", [])),
                master_data_refs=list(raw.get("master_data_refs", [])),
            )

        # Default realistic fixture for any .mp4 path in offline/mock mode.
        default_transcript = (
            "Hi team, I am in PRD client 100 posting vendor invoice for Acme Corp "
            "(contact jane.doe@acmecorp.com, phone +1-555-234-5678, IBAN DE89370400440532013000, "
            "Tax ID 123-45-6789) using payment term Z045. Expected net due date +45 days, "
            "but ZCL_PAYMENT_HELPER returned 0 days and threw message ZPAY 001."
        )
        frames = [
            SampledFrame(
                timestamp_s=1.5,
                tcode="OBB8",
                screen_title="Change View Terms of Payment: Overview (PRD/100)",
                fields={
                    "V_T052-ZTERM": "Z045",
                    "VENDOR_EMAIL": "jane.doe@acmecorp.com",
                    "VENDOR_IBAN": "DE89370400440532013000",
                },
                statusbar={"type": "E", "id": "SV", "number": "004", "text": "Entry Z045 does not exist in T052"},
            ),
            SampledFrame(
                timestamp_s=6.0,
                tcode="FB60",
                screen_title="Enter Vendor Invoice (PRD/100)",
                fields={
                    "INVFO-ACCNT": "100042",
                    "INVFO-ZTERM": "Z045",
                    "VENDOR_TAX": "123-45-6789",
                    "VENDOR_PHONE": "+1-555-234-5678",
                },
                statusbar={"type": "E", "id": "ZPAY", "number": "001", "text": "Payment term Z045 not configured; ZCL_PAYMENT_HELPER returned 0 days"},
            ),
        ]
        return RawRecordingAnalysis(
            recording_path=str(path),
            observed_sid="PRD",
            observed_client="100",
            frames=frames,
            transcript=transcript if transcript is not None else default_transcript,
            expected_behavior="Payment term Z045 exists in T052 and ZCL_PAYMENT_HELPER computes +45 net days.",
            actual_behavior="Error ZPAY 001: Entry Z045 missing in T052 and ZCL_PAYMENT_HELPER returned 0 days.",
            suspected_objects=[
                {"kind": "config", "object": "V_T052", "key": "Z045", "transaction": "OBB8"},
                {"kind": "code", "object_type": "CLAS", "object_name": "ZCL_PAYMENT_HELPER"},
            ],
            master_data_refs=[
                {
                    "entity": "VENDOR",
                    "source_id": "100042",
                    "masked_id": "V_MASK_01",
                    "fields": {"NAME1": "Acme Corp", "EMAIL": "jane.doe@acmecorp.com", "IBAN": "DE89370400440532013000"},
                }
            ],
        )
