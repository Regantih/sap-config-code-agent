# Issue-to-Fix (`type: fix`)

Fix broken SAP S/4HANA functionality starting from a **screen recording (`.mp4`)** of an issue observed in production — **without ever connecting to or writing to production**.

---

## End-to-End Flow

1. **Analyze Recording (`sap_issue_analyze_recording`)**
   - Uses the pluggable `VideoAnalyzer` interface (`src/sap_cc_agent/issue_mod/analyzer.py`) to sample frames, OCR SAP screens (tcode, field values, statusbar messages, short dumps), and ingest any voice-over transcript.
   - Ships with a deterministic `MockVideoAnalyzer` (accepting a JSON frame-set or `.mp4` path) so CI and demos run with zero SAP and zero paid APIs.
2. **Redact PII First (`redact_analysis`)**
   - Emails, IBANs, tax IDs, phone numbers, card numbers, and customer/vendor names are redacted **before** the issue record is persisted or returned to the model.
   - Production SID/client (`PRD/100`) is recorded as read-only metadata only; `production_access_blocked = true`.
3. **Replicate Masked Master Data in Sandbox (`sap_issue_propose_master_data`)**
   - Proposes a minimal, masked master-data package (e.g., `V_MASK_01` via OData CBO) targeting an **approved sandbox** (production SIDs are refused).
   - Human approves the package by SHA-256 hash (`sapcc approve`) before execution.
4. **Reproduce in Sandbox (`sap_issue_reproduce`)**
   - Verifies all masked master data exists in the sandbox. If anything is missing, **stops immediately** (`must_stop = true`) and lists exact missing prerequisites.
   - Confirms the defect manifests in the sandbox before any fix is proposed.
5. **Root-Cause & Conflict Check (`sap_issue_root_cause`)**
   - Classifies the defect (`config`, `code`, or `config+code`).
   - Lists conflicts: objects locked in other transports, overlapping customizing, and transport ordering dependencies.
6. **Propose, Approve & Apply Fix**
   - Uses the standard Config (`sap_cfg_*`) and Code (`sap_code_*`) tools with human hash approval, diff review, syntax check, ATC gate, ABAP Unit gate, and activation.
7. **Regression Replay (`sap_issue_verify_regression`)**
   - Replays the reproduced scenario in the sandbox and logs verification evidence to the SQLite journal and HMAC audit log.
8. **Deliver Fix Report (`sap_work_deliver_report` / `sap_issue_fix_report`)**
   - Generates a Markdown Fix Report listing conflicts, required approvers (Functional Owner, ABAP Lead, Transport Owner), risks, recommendations, and assigned transports (**never released or imported**).

---

## Plugging In a Real Video/OCR Analyzer

Implement the `VideoAnalyzer` protocol in `src/sap_cc_agent/issue_mod/analyzer.py`:

```python
class LocalFfmpegTesseractAnalyzer:
    def analyze(self, recording_path: Path, transcript: str | None = None) -> RawRecordingAnalysis:
        # 1. Sample keyframes with ffmpeg
        # 2. OCR frames locally (Tesseract / PaddleOCR)
        # 3. Optional local Whisper transcription
        # 4. Return RawRecordingAnalysis -> redact_analysis() runs automatically
        ...
```

Pass it into `SapOrchestrator(policy, video_analyzer=LocalFfmpegTesseractAnalyzer())`.
