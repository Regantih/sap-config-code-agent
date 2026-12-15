"""Sandbox policy engine: system allowlist, mode ceiling, tcode/namespace/transport guards."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

MODES = ("read", "plan", "change")

# Real SAP transactions hard-blocked across all modes (transports, users/roles,
# client/basis admin, OS commands, arbitrary table/code execution outside ADT).
DEFAULT_BLOCKED_TRANSACTIONS: tuple[str, ...] = (
    # Transport management & release/import
    "STMS", "STMS_IMPORT", "STMS_QA", "SE01", "SE03", "SE06", "SE09", "SE10", "SCC1",
    # Client & system administration
    "SCC4", "SCC5", "SCC9", "SCCL", "RZ04", "RZ10", "RZ11", "SM04", "SM21", "SM49",
    "SM59", "SM69", "SICF", "STRUST", "STRUSTSSO2", "AL11", "CG3Y", "CG3Z", "ST22",
    # User & authorization management
    "SU01", "SU02", "SU03", "SU10", "SU24", "SU25", "PFCG", "SUIM",
    # Classic GUI code/DDIC/mass-change transactions (code must go through gated ADT)
    "SE11", "SE14", "SE16N", "UASE16N", "SE18", "SE19", "SE24", "SE37", "SE38", "SA38",
    "SE80", "SE93", "SM31", "SM36", "SM37", "SCPR20", "LSMW", "SHDB", "SECATT", "SCAT",
    "CMOD", "SMOD", "SEGW", "WE19", "BD87",
)

# Multilingual destructive/release/import/post button label patterns (EN/DE/FR/ES).
DEFAULT_DENY_PATTERNS: tuple[str, ...] = (
    r"delet", r"l[öo]sch", r"supprim", r"elimin", r"\bremove\b", r"entfern",
    r"releas", r"freigeb", r"lib[ée]r", r"\bimport", r"\breset\b", r"zurücksetz",
    r"initiali[sz]", r"reorgani", r"archiv", r"\bpost\b", r"\bbuchen\b",
    r"mass change", r"massenpflege",
)

# SAP function codes (fcodes) that are always blocked on GUI actions.
DEFAULT_DENY_FCODES: tuple[str, ...] = (
    "DELE", "DEL", "DLT", "RELE", "RELEASE", "IMPO", "IMPORT", "POST", "BUCH",
)

DEFAULT_SAVE_PATTERNS: tuple[str, ...] = (
    r"\bsave\b", r"sichern", r"speichern", r"enregistr", r"guardar", r"activat", r"aktivier",
)

DEFAULT_HALT_PATTERNS: tuple[str, ...] = (
    r"cross-client", r"client-independent", r"mandantenübergreifend", r"mandantenunabhängig",
    r"data will be lost", r"daten gehen verloren", r"unsaved data",
    r"not authori[sz]ed", r"no authori[sz]ation", r"keine berechtigung",
    r"runtime error", r"laufzeitfehler", r"short dump",
    r"scripting.*(disabled|read.only)",
    r"really delete", r"wirklich löschen",
)

TRANSPORT_REQUEST_RE = re.compile(r"^[A-Z0-9]{3}K9\d{5}$")
TCODE_RE = re.compile(r"^(/[A-Z0-9]{1,10}/)?[A-Z0-9_]{2,20}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
EASY_ACCESS_TCODES = frozenset({"SESSION_MANAGER", "S000", "SMEN"})
ALLOWED_CODE_OBJECT_TYPES = frozenset({"CLAS", "PROG", "DDLS", "BDEF", "SRVD"})

NAMED_KEYS = {
    "enter": 0, "help": 1, "choose": 2, "back": 3, "value_help": 4, "execute": 8,
    "save": 11, "cancel": 12, "exit": 15, "find": 71,
    "first_page": 80, "page_up": 81, "page_down": 82, "last_page": 83,
}


class PolicyViolation(Exception):
    """Raised when an operation violates sandbox, mode, package, or safety policy."""

    def __init__(self, code: str, message: str, *, halt: bool = False):
        super().__init__(message)
        self.code = code
        self.halt = halt


@dataclass(frozen=True)
class SandboxEntry:
    sid: str
    client: str
    role: str = "sandbox"
    adt_url: str = ""
    description: str = ""


@dataclass
class Policy:
    state_dir: Path
    key_file: Path
    packages_dir: Path
    max_mode: str = "plan"
    command_timeout_s: float = 30.0
    max_retries_per_step: int = 3
    backend: str = "mock"
    sandboxes: list[SandboxEntry] = field(default_factory=list)
    production_sids: list[str] = field(default_factory=lambda: ["PRD", "P01", "PS4", "P00"])
    production_host_patterns: list[str] = field(default_factory=lambda: ["prod", "prd"])
    production_title_pattern: str = r"\b(PRD|PROD|Production|Produktiv)\b"
    blocked_transactions: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_TRANSACTIONS))
    navigate_allowlist: list[str] = field(default_factory=list)
    execute_allowed_transactions: list[str] = field(default_factory=lambda: ["SE16", "SE16H", "OBB8"])
    allowed_abap_namespaces: list[str] = field(default_factory=lambda: ["Z", "Y"])
    max_atc_priority_block: int = 2
    require_unit_tests_pass: bool = True
    deny_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_DENY_PATTERNS))
    deny_fcodes: list[str] = field(default_factory=lambda: list(DEFAULT_DENY_FCODES))
    save_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_SAVE_PATTERNS))
    halt_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_HALT_PATTERNS))

    @classmethod
    def load(cls, path: Path) -> Policy:
        path = Path(path).expanduser().resolve()
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        base = path.parent

        def resolve_path(value: str | None, default: str) -> Path:
            raw = Path(str(value or default)).expanduser()
            return raw if raw.is_absolute() else (base / raw).resolve()

        srv = data.get("server", {})
        safety = data.get("safety", {})
        pol = cls(
            state_dir=resolve_path(srv.get("state_dir"), "~/.sapcc"),
            key_file=resolve_path(srv.get("key_file"), "~/.sapcc/signing.key"),
            packages_dir=resolve_path(srv.get("packages_dir"), "../packages"),
            max_mode=str(srv.get("max_mode", "plan")),
            command_timeout_s=float(srv.get("command_timeout_s", 30.0)),
            max_retries_per_step=int(srv.get("max_retries_per_step", 3)),
            backend=str(srv.get("backend", "mock")),
        )
        if pol.max_mode not in MODES:
            raise ValueError(f"max_mode must be one of {MODES}")
        pol.sandboxes = [
            SandboxEntry(
                sid=str(s["sid"]).upper(),
                client=str(s["client"]).zfill(3),
                role=str(s.get("role", "sandbox")).lower(),
                adt_url=str(s.get("adt_url", "")),
                description=str(s.get("description", "")),
            )
            for s in data.get("sandboxes", [])
        ]
        for attr in (
            "production_sids", "production_host_patterns", "production_title_pattern",
            "navigate_allowlist", "execute_allowed_transactions",
            "allowed_abap_namespaces", "max_atc_priority_block", "require_unit_tests_pass",
        ):
            if attr in safety:
                setattr(pol, attr, safety[attr])
        # Built-in safety lists can only be extended, never shortened.
        for attr in ("blocked_transactions", "deny_patterns", "save_patterns", "halt_patterns"):
            extra = safety.get(f"extra_{attr}", [])
            setattr(pol, attr, getattr(pol, attr) + list(extra))
        pol.production_sids = [s.upper() for s in pol.production_sids]
        pol.blocked_transactions = [t.upper() for t in pol.blocked_transactions]
        pol.navigate_allowlist = [t.upper() for t in pol.navigate_allowlist]
        pol.execute_allowed_transactions = [t.upper() for t in pol.execute_allowed_transactions]
        pol.allowed_abap_namespaces = [ns.upper() for ns in pol.allowed_abap_namespaces]
        return pol

    def mode_allows(self, required_mode: str) -> bool:
        return MODES.index(required_mode) <= MODES.index(self.max_mode)

    def require_mode(self, required_mode: str) -> None:
        if not self.mode_allows(required_mode):
            raise PolicyViolation(
                "MODE_DISABLED",
                f"Operation requires '{required_mode}' mode, but server max_mode is '{self.max_mode}'.",
            )

    def check_sandbox(self, sid: str, client: str, *, title: str = "", adt_url: str = "") -> SandboxEntry:
        sid = (sid or "").upper().strip()
        client = str(client or "").zfill(3)
        if sid in self.production_sids:
            raise PolicyViolation("PRODUCTION_SID", f"{sid} is blocked as a production SID.", halt=True)
        if title and self.production_title_pattern and re.search(self.production_title_pattern, title, re.I):
            raise PolicyViolation("PRODUCTION_TITLE", f"Window title '{title}' looks like production.", halt=True)
        url_to_check = adt_url
        matched: SandboxEntry | None = None
        for entry in self.sandboxes:
            if entry.sid == sid and entry.client == client:
                matched = entry
                url_to_check = url_to_check or entry.adt_url
                break
        if url_to_check:
            host = (urlparse(url_to_check).hostname or "").lower()
            for pat in self.production_host_patterns:
                if pat.lower() in host:
                    raise PolicyViolation(
                        "PRODUCTION_HOST",
                        f"Host '{host}' matches production pattern '{pat}'.",
                        halt=True,
                    )
        if matched is None:
            raise PolicyViolation(
                "SANDBOX_NOT_APPROVED",
                f"{sid}/{client} is not in the approved sandbox list.",
                halt=True,
            )
        if matched.role != "sandbox":
            raise PolicyViolation(
                "NOT_SANDBOX",
                f"{sid}/{client} has role '{matched.role}', not 'sandbox'.",
                halt=True,
            )
        return matched

    def check_transaction(self, tcode: str, package_transactions: list[str] | None) -> str:
        raw = (tcode or "").strip().upper()
        while raw.startswith(("/N", "/O")):
            raw = raw[2:]
        if not TCODE_RE.match(raw):
            raise PolicyViolation("INVALID_TCODE", f"'{tcode}' is not a valid transaction code.")
        if raw in self.blocked_transactions:
            raise PolicyViolation(
                "BLOCKED_TRANSACTION",
                f"{raw} is hard-blocked by server policy.",
                halt=True,
            )
        if package_transactions is not None:
            allowed = {t.upper() for t in package_transactions} | EASY_ACCESS_TCODES
            if raw not in allowed:
                raise PolicyViolation(
                    "OUT_OF_SCOPE_TRANSACTION",
                    f"{raw} is outside the approved package transactions {sorted(allowed - EASY_ACCESS_TCODES)}.",
                )
            return raw
        # Default-deny outside a run: navigate_allowlist must explicitly include the tcode.
        allowed = set(self.navigate_allowlist) | EASY_ACCESS_TCODES
        if raw not in allowed:
            raise PolicyViolation(
                "NOT_IN_NAVIGATE_ALLOWLIST",
                f"{raw} is not in safety.navigate_allowlist (default-deny).",
            )
        return raw

    def check_post_action_transaction(self, current_tcode: str) -> None:
        tc = (current_tcode or "").strip().upper()
        if tc and tc in self.blocked_transactions:
            raise PolicyViolation(
                "ENTERED_BLOCKED_TRANSACTION",
                f"Session entered blocked transaction {tc}. Halting.",
                halt=True,
            )

    def check_execute_allowed(self, current_tcode: str, package_transactions: list[str] | None) -> None:
        tc = (current_tcode or "").strip().upper()
        allowed = set(self.execute_allowed_transactions) | {t.upper() for t in (package_transactions or [])}
        if tc not in allowed:
            raise PolicyViolation(
                "EXECUTE_NOT_ALLOWED",
                f"Execute (F8) is not permitted in transaction '{tc}'.",
            )

    def check_button_or_fcode(self, *, label: str = "", fcode: str = "", allow_save: bool = False) -> str:
        fc = (fcode or "").strip().upper()
        if fc in self.deny_fcodes:
            raise PolicyViolation("DENIED_FCODE", f"Function code '{fc}' is hard-blocked.", halt=True)
        for pat in self.deny_patterns:
            if label and re.search(pat, label, re.I):
                raise PolicyViolation("DENIED_ACTION", f"Action '{label}' matched deny pattern /{pat}/.", halt=True)
        for pat in self.save_patterns:
            if label and re.search(pat, label, re.I):
                if not allow_save:
                    raise PolicyViolation("SAVE_NOT_ALLOWED", f"Save action '{label}' requires an active approved run with save budget.")
                return "save"
        return "normal"

    def check_abap_object_name(self, object_type: str, object_name: str) -> tuple[str, str]:
        otype = (object_type or "").strip().upper()
        oname = (object_name or "").strip().upper()
        if otype not in ALLOWED_CODE_OBJECT_TYPES:
            raise PolicyViolation(
                "UNSUPPORTED_OBJECT_TYPE",
                f"ABAP object type '{otype}' is not supported. Allowed: {sorted(ALLOWED_CODE_OBJECT_TYPES)}.",
            )
        if not re.fullmatch(r"(/[A-Z0-9_]{1,10}/)?[A-Z][A-Z0-9_]{1,39}", oname):
            raise PolicyViolation("INVALID_OBJECT_NAME", f"Invalid ABAP object name '{object_name}'.")
        if oname.startswith("SAP"):
            raise PolicyViolation("STANDARD_SAP_OBJECT", f"Modifying standard SAP object '{oname}' is forbidden.", halt=True)
        if not any(oname.startswith(ns) for ns in self.allowed_abap_namespaces):
            raise PolicyViolation(
                "NAMESPACE_NOT_ALLOWED",
                f"Object '{oname}' is outside allowed customer namespaces {self.allowed_abap_namespaces}.",
                halt=True,
            )
        return otype, oname

    def halt_reason(self, texts: list[str]) -> str | None:
        for text in texts:
            for pat in self.halt_patterns:
                if text and re.search(pat, text, re.I):
                    return f"'{text}' matched halt pattern /{pat}/"
        return None


def validate_safe_name(name: str) -> str:
    if not SAFE_FILENAME_RE.fullmatch(name or "") or ".." in name:
        raise PolicyViolation("BAD_FILENAME", f"Unsafe name '{name}'. Use [A-Za-z0-9][A-Za-z0-9_-]{{0,79}}.")
    return name


def normalize_field_name(control_id: str) -> str:
    last = control_id.rstrip("/").split("/")[-1]
    last = re.sub(r"\[\d+(,\d+)?\]$", "", last)
    return re.sub(r"^(txt|ctxt|chk|rad|cmb|pwd|lbl|btn|tab|tbl|shell|cntl)", "", last).upper()
