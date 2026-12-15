"""Sandbox governance policy: system allowlist, mode ceiling, transaction/namespace/transport guards."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from urllib.parse import urlparse

MODES: tuple[str, ...] = ("read", "plan", "change")


class SapVirtualKey(IntEnum):
    """SAP GUI Scripting VKey numeric codes."""

    ENTER = 0
    F1_HELP = 1
    F2_CHOOSE = 2
    F3_BACK = 3
    F4_VALUE_HELP = 4
    F8_EXECUTE = 8
    CTRL_S_SAVE = 11
    F12_CANCEL = 12
    SHIFT_F3_EXIT = 15
    CTRL_F_FIND = 71
    PAGE_TOP = 80
    PAGE_PREV = 81
    PAGE_NEXT = 82
    PAGE_BOTTOM = 83


KEY_ALIAS_TABLE: dict[str, SapVirtualKey] = {
    "enter": SapVirtualKey.ENTER,
    "help": SapVirtualKey.F1_HELP,
    "choose": SapVirtualKey.F2_CHOOSE,
    "back": SapVirtualKey.F3_BACK,
    "value_help": SapVirtualKey.F4_VALUE_HELP,
    "execute": SapVirtualKey.F8_EXECUTE,
    "save": SapVirtualKey.CTRL_S_SAVE,
    "cancel": SapVirtualKey.F12_CANCEL,
    "exit": SapVirtualKey.SHIFT_F3_EXIT,
    "find": SapVirtualKey.CTRL_F_FIND,
    "first_page": SapVirtualKey.PAGE_TOP,
    "page_up": SapVirtualKey.PAGE_PREV,
    "page_down": SapVirtualKey.PAGE_NEXT,
    "last_page": SapVirtualKey.PAGE_BOTTOM,
}

NAMED_KEYS: dict[str, int] = {alias: int(vkey) for alias, vkey in KEY_ALIAS_TABLE.items()}


def resolve_virtual_key(name: str) -> int | None:
    member = KEY_ALIAS_TABLE.get((name or "").strip().lower())
    return int(member) if member is not None else None


# Hard-blocked SAP transactions across all modes (transports, basis/client admin,
# user/role admin, and classic GUI DDIC/code editors that bypass gated ADT).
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

# Categorized UI action deny rules (EN/DE/FR/ES).
DENY_ACTION_CATALOG: dict[str, tuple[str, ...]] = {
    "deletion": (r"delet", r"l[öo]sch", r"supprim", r"elimin", r"\bremove\b", r"entfern"),
    "transport_lifecycle": (r"releas", r"freigeb", r"lib[ée]r", r"\bimport"),
    "system_reset": (r"\breset\b", r"zurücksetz", r"initiali[sz]e?", r"reorgani[sz]"),
    "posting_and_mass_ops": (r"archiv", r"\bpost(ing)?\b", r"\bbuchen\b", r"mass change", r"massenpflege"),
}

DEFAULT_DENY_PATTERNS: tuple[str, ...] = tuple(
    pat for group in DENY_ACTION_CATALOG.values() for pat in group
)

# SAP GUI function codes always blocked.
DEFAULT_DENY_FCODES: tuple[str, ...] = (
    "DELE", "DEL", "DLT", "RELE", "RELEASE", "IMPO", "IMPORT", "POST", "BUCH",
)

DEFAULT_SAVE_PATTERNS: tuple[str, ...] = (
    r"\bsave\b", r"sichern", r"speichern", r"enregistr", r"guardar", r"activat", r"aktivier",
)

# Structured SAP risk halt rules organized by SAP message class / operational risk.
HALT_RULE_CATALOG: dict[str, tuple[str, ...]] = {
    # SAP message class TK / SV: client-independent / cross-client customizing warnings
    "cross_client_customizing": (
        r"\bTK\s*430\b",
        r"\bSV\s*054\b",
        r"cross[- ]client",
        r"client[- ]independent",
        r"mandanten[üu]bergreifend",
        r"mandantenunabh[äa]ngig",
    ),
    # SAP authorization checks (SU53 / message class 00, S#)
    "authorization_failure": (
        r"\b00\s*172\b",
        r"no\s+authori[sz]ation",
        r"not\s+authori[sz]ed",
        r"keine\s+berechtigung",
        r"missing\s+authori[sz]ation",
    ),
    # ABAP runtime terminations / ST22 short dumps / RABAX
    "abap_short_dump": (
        r"rabax",
        r"abap\s+runtime\s+error",
        r"\bruntime\s+error\b",
        r"\bshort\s+dump\b",
        r"\blaufzeitfehler\b",
        r"system_core_dumped",
    ),
    # Unsaved data / irreversible deletion confirmations
    "destructive_confirmation": (
        r"data\s+will\s+be\s+lost",
        r"daten\s+gehen\s+verloren",
        r"unsaved\s+data",
        r"really\s+delete",
        r"wirklich\s+l[öo]schen",
    ),
    # SAP GUI scripting disabled or read-only profile parameter
    "scripting_restricted": (
        r"user_scripting.*(disabled|read[- ]?only)",
        r"scripting.*(disabled|read[- ]?only)",
    ),
}

DEFAULT_HALT_PATTERNS: tuple[str, ...] = tuple(
    pat for group in HALT_RULE_CATALOG.values() for pat in group
)

TRANSPORT_REQUEST_RE = re.compile(r"^[A-Z0-9]{3}K9\d{5}$")
TCODE_RE = re.compile(r"^(/[A-Z0-9]{1,10}/)?[A-Z0-9_]{2,20}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
EASY_ACCESS_TCODES = frozenset({"SESSION_MANAGER", "S000", "SMEN"})
ALLOWED_CODE_OBJECT_TYPES = frozenset({"CLAS", "PROG", "DDLS", "BDEF", "SRVD"})

_DEFAULT_PROD_TITLE_REGEX = r"\b(?:PRD|PROD|Production|Produktiv)\b"
_DYNPRO_WIDGET_PREFIX_RE = re.compile(
    r"^(?:txt|ctxt|chk|rad|cmb|pwd|lbl|btn|tab|tbl|shell|cntl)"
)
_DYNPRO_COORD_SUFFIX_RE = re.compile(r"\[\d+(?:,\d+)?\]$")


def _list_factory(items: tuple[str, ...] | list[str]) -> Callable[[], list[str]]:
    snapshot = tuple(items)
    return lambda: list(snapshot)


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
    odata_url: str = ""
    odata_auth_mode: str = "api_key"
    odata_token_url: str = ""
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
    config_backend: str = ""
    adt_backend: str = ""
    llm_provider: str = ""
    llm_model: str = ""
    llm_max_tokens: int | None = None
    llm_resource_group: str = ""
    llm_deployment_id: str = ""
    llm_aicore_mode: str = ""
    codegen_max_iterations: int = 3
    sandboxes: list[SandboxEntry] = field(default_factory=list)
    production_sids: list[str] = field(default_factory=_list_factory(("PRD", "P01", "PS4", "P00")))
    production_host_patterns: list[str] = field(default_factory=_list_factory(("prod", "prd")))
    production_title_pattern: str = _DEFAULT_PROD_TITLE_REGEX
    blocked_transactions: list[str] = field(default_factory=_list_factory(DEFAULT_BLOCKED_TRANSACTIONS))
    navigate_allowlist: list[str] = field(default_factory=_list_factory(()))
    execute_allowed_transactions: list[str] = field(default_factory=_list_factory(("SE16", "SE16H", "OBB8")))
    allowed_abap_namespaces: list[str] = field(default_factory=_list_factory(("Z", "Y")))
    max_atc_priority_block: int = 2
    require_unit_tests_pass: bool = True
    deny_patterns: list[str] = field(default_factory=_list_factory(DEFAULT_DENY_PATTERNS))
    deny_fcodes: list[str] = field(default_factory=_list_factory(DEFAULT_DENY_FCODES))
    save_patterns: list[str] = field(default_factory=_list_factory(DEFAULT_SAVE_PATTERNS))
    halt_patterns: list[str] = field(default_factory=_list_factory(DEFAULT_HALT_PATTERNS))

    @classmethod
    def load(cls, config_path: Path) -> Policy:
        resolved = Path(config_path).expanduser().resolve()
        raw_text = resolved.read_text(encoding="utf-8")
        parsed = tomllib.loads(raw_text)
        base_dir = resolved.parent

        def _resolve_dir(configured: str | None, fallback: str) -> Path:
            candidate = Path(str(configured or fallback)).expanduser()
            if candidate.is_absolute():
                return candidate
            return (base_dir / candidate).resolve()

        srv_cfg = parsed.get("server", {})
        safety_cfg = parsed.get("safety", {})
        mode_value = str(srv_cfg.get("max_mode", "plan"))
        if mode_value not in MODES:
            allowed_str = ", ".join(MODES)
            raise ValueError(f"Unsupported server.max_mode '{mode_value}'; expected one of: {allowed_str}")

        llm_cfg = parsed.get("llm", {})
        pol = cls(
            state_dir=_resolve_dir(srv_cfg.get("state_dir"), "~/.sapcc"),
            key_file=_resolve_dir(srv_cfg.get("key_file"), "~/.sapcc/signing.key"),
            packages_dir=_resolve_dir(srv_cfg.get("packages_dir"), "../packages"),
            max_mode=mode_value,
            command_timeout_s=float(srv_cfg.get("command_timeout_s", 30.0)),
            max_retries_per_step=int(srv_cfg.get("max_retries_per_step", 3)),
            backend=str(srv_cfg.get("backend", "mock")),
            config_backend=str(srv_cfg.get("config_backend", "")),
            adt_backend=str(srv_cfg.get("adt_backend", "")),
            llm_provider=str(llm_cfg.get("provider", srv_cfg.get("llm_provider", ""))),
            llm_model=str(llm_cfg.get("model", srv_cfg.get("llm_model", ""))),
            llm_max_tokens=(
                max(1, int(llm_cfg["max_tokens"]))
                if "max_tokens" in llm_cfg and llm_cfg["max_tokens"] is not None
                else (
                    max(1, int(srv_cfg["llm_max_tokens"]))
                    if "llm_max_tokens" in srv_cfg and srv_cfg["llm_max_tokens"] is not None
                    else None
                )
            ),
            llm_resource_group=str(llm_cfg.get("resource_group", llm_cfg.get("aicore_resource_group", ""))),
            llm_deployment_id=str(llm_cfg.get("deployment_id", llm_cfg.get("aicore_deployment_id", ""))),
            llm_aicore_mode=str(llm_cfg.get("aicore_mode", "")),
            codegen_max_iterations=max(1, int(llm_cfg.get("codegen_max_iterations", srv_cfg.get("codegen_max_iterations", 3)))),
        )
        pol.sandboxes = [
            SandboxEntry(
                sid=str(item["sid"]).upper(),
                client=str(item["client"]).zfill(3),
                role=str(item.get("role", "sandbox")).lower(),
                adt_url=str(item.get("adt_url", "")),
                odata_url=str(item.get("odata_url", "")),
                odata_auth_mode=str(item.get("odata_auth_mode", "api_key")),
                odata_token_url=str(item.get("odata_token_url", "")),
                description=str(item.get("description", "")),
            )
            for item in parsed.get("sandboxes", [])
        ]
        for key in (
            "production_sids",
            "production_host_patterns",
            "production_title_pattern",
            "navigate_allowlist",
            "execute_allowed_transactions",
            "allowed_abap_namespaces",
            "max_atc_priority_block",
            "require_unit_tests_pass",
        ):
            if key in safety_cfg:
                setattr(pol, key, safety_cfg[key])
        # Built-in safety lists may only be extended via extra_* keys, never shortened.
        for key in ("blocked_transactions", "deny_patterns", "save_patterns", "halt_patterns"):
            additions = safety_cfg.get(f"extra_{key}", [])
            if additions:
                setattr(pol, key, [*getattr(pol, key), *additions])

        pol.production_sids = list(map(str.upper, pol.production_sids))
        pol.blocked_transactions = list(map(str.upper, pol.blocked_transactions))
        pol.navigate_allowlist = list(map(str.upper, pol.navigate_allowlist))
        pol.execute_allowed_transactions = list(map(str.upper, pol.execute_allowed_transactions))
        pol.allowed_abap_namespaces = list(map(str.upper, pol.allowed_abap_namespaces))
        return pol

    def mode_allows(self, required_mode: str) -> bool:
        return MODES.index(required_mode) <= MODES.index(self.max_mode)

    def require_mode(self, required_mode: str) -> None:
        if not self.mode_allows(required_mode):
            raise PolicyViolation(
                "MODE_DISABLED",
                f"Operation requires '{required_mode}' mode, but server max_mode is '{self.max_mode}'.",
            )

    def _is_production_title(self, title: str) -> bool:
        if not title or not self.production_title_pattern:
            return False
        return re.search(self.production_title_pattern, title, flags=re.IGNORECASE) is not None

    def _find_sandbox(self, sid: str, client: str) -> SandboxEntry | None:
        return next(
            (sb for sb in self.sandboxes if (sb.sid, sb.client) == (sid, client)),
            None,
        )

    def check_sandbox(
        self, sid: str, client: str, *, title: str = "", adt_url: str = "", host: str = ""
    ) -> SandboxEntry:
        norm_sid = (sid or "").upper().strip()
        norm_client = str(client or "").zfill(3)
        if norm_sid in self.production_sids:
            raise PolicyViolation("PRODUCTION_SID", f"{norm_sid} is blocked as a production SID.", halt=True)
        if self._is_production_title(title):
            raise PolicyViolation("PRODUCTION_TITLE", f"Window title '{title}' looks like production.", halt=True)

        matched = self._find_sandbox(norm_sid, norm_client)
        hosts_to_check: list[str] = []
        if host:
            hosts_to_check.append(host.lower())
        for candidate_url in (
            adt_url,
            matched.adt_url if matched else "",
            matched.odata_url if matched else "",
        ):
            if candidate_url:
                parsed_host = (urlparse(candidate_url).hostname or "").lower()
                if parsed_host:
                    hosts_to_check.append(parsed_host)
        for h in hosts_to_check:
            for pat in self.production_host_patterns:
                if pat.lower() in h:
                    raise PolicyViolation(
                        "PRODUCTION_HOST",
                        f"Host '{h}' matches production pattern '{pat}'.",
                        halt=True,
                    )
        if matched is None:
            raise PolicyViolation(
                "SANDBOX_NOT_APPROVED",
                f"{norm_sid}/{norm_client} is not in the approved sandbox list.",
                halt=True,
            )
        if matched.role != "sandbox":
            raise PolicyViolation(
                "NOT_SANDBOX",
                f"{norm_sid}/{norm_client} has role '{matched.role}', not 'sandbox'.",
                halt=True,
            )
        return matched

    def check_transaction(
        self,
        tcode: str,
        scoped_transactions: list[str] | None = None,
    ) -> str:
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
        if scoped_transactions is not None:
            allowed = {t.upper() for t in scoped_transactions} | EASY_ACCESS_TCODES
            if raw not in allowed:
                raise PolicyViolation(
                    "OUT_OF_SCOPE_TRANSACTION",
                    f"{raw} is outside the approved package transactions {sorted(allowed - EASY_ACCESS_TCODES)}.",
                )
            return raw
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

    def check_execute_allowed(self, current_tcode: str, package_transactions: list[str] | None = None) -> None:
        tc = (current_tcode or "").strip().upper()
        if tc not in self.execute_allowed_transactions:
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
                    raise PolicyViolation(
                        "SAVE_NOT_ALLOWED",
                        f"Save action '{label}' requires an active approved run with save budget.",
                    )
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
            raise PolicyViolation(
                "STANDARD_SAP_OBJECT",
                f"Modifying standard SAP object '{oname}' is forbidden.",
                halt=True,
            )
        if not any(oname.startswith(ns) for ns in self.allowed_abap_namespaces):
            raise PolicyViolation(
                "NAMESPACE_NOT_ALLOWED",
                f"Object '{oname}' is outside allowed customer namespaces {self.allowed_abap_namespaces}.",
                halt=True,
            )
        return otype, oname

    def halt_reason(self, messages: list[str]) -> str | None:
        for msg in messages:
            if not msg:
                continue
            for pat in self.halt_patterns:
                if re.search(pat, msg, flags=re.IGNORECASE):
                    return f"'{msg}' matched halt rule /{pat}/"
        return None


def validate_safe_name(name: str) -> str:
    if not SAFE_FILENAME_RE.fullmatch(name or "") or ".." in name:
        raise PolicyViolation("BAD_FILENAME", f"Unsafe name '{name}'. Use [A-Za-z0-9][A-Za-z0-9_-]{{0,79}}.")
    return name


def normalize_field_name(control_path: str) -> str:
    """Extract the canonical uppercase SAP Dynpro field name from a GUI control path."""
    segments = [seg for seg in (control_path or "").split("/") if seg]
    leaf = segments[-1] if segments else ""
    without_coords = _DYNPRO_COORD_SUFFIX_RE.sub("", leaf)
    return _DYNPRO_WIDGET_PREFIX_RE.sub("", without_coords).upper()
