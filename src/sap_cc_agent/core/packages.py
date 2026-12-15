"""Unified Config + Code change packages and HMAC-signed human approval store."""

from __future__ import annotations

import fcntl
import getpass
import hashlib
import json
import os
import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .envelope import EnvelopeError, seal, unseal, utcnow_iso
from .policy import (
    ALLOWED_CODE_OBJECT_TYPES,
    TRANSPORT_REQUEST_RE,
    PolicyViolation,
    normalize_field_name,
)

APPROVAL_STORE_FILENAME = "human_approvals.json"
APPROVAL_LOCK_FILENAME = "human_approvals.lock"


@dataclass
class ConfigChange:
    id: str
    object: str
    key: str
    transaction: str = ""
    api_target: str = ""
    description: str = ""
    fields: dict[str, str] = field(default_factory=lambda: {})
    checkboxes: dict[str, bool] = field(default_factory=dict)
    verify: dict[str, Any] = field(default_factory=dict)


@dataclass
class CodeObjectSpec:
    object_type: str
    object_name: str
    abap_package: str
    action: str = "edit"  # create | edit | upsert
    description: str = ""


@dataclass
class ChangePackage:
    id: str
    title: str
    sid: str
    client: str
    path: Path
    sha256: str
    description: str = ""
    expires: str | None = None
    transactions: list[str] = field(default_factory=list)
    customizing_transport: str | None = None
    workbench_transport: str | None = None
    max_saves: int = 1
    max_commands: int = 300
    extra_values: list[str] = field(default_factory=lambda: [])
    config_changes: list[ConfigChange] = field(default_factory=list)
    code_objects: list[CodeObjectSpec] = field(default_factory=list)
    allow_delete: bool = False
    code_deletions: list[str] = field(default_factory=list)  # "TYPE:NAME", e.g. "CLAS:ZCL_OLD"
    require_atc: bool = True
    max_atc_priority: int = 2
    require_unit_tests: bool = True
    decisions: list[dict[str, Any]] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=lambda: [])

    @classmethod
    def load(cls, path: Path) -> ChangePackage:
        raw_bytes = Path(path).read_bytes()
        parsed = tomllib.loads(raw_bytes.decode(encoding="utf-8"))
        pkg = parsed.get("package", {})
        transports = parsed.get("transports", {})
        gates = parsed.get("code_gates", {})

        cfg_changes = [
            ConfigChange(
                id=str(c.get("id") or f"cfg-{idx + 1}"),
                object=str(c.get("object", "")),
                key=str(c.get("key", "")),
                transaction=str(c.get("transaction", "")).upper(),
                api_target=str(c.get("api_target", "")),
                description=str(c.get("description", "")),
                fields={str(k).upper(): str(v) for k, v in c.get("fields", {}).items()},
                checkboxes={str(k).upper(): bool(v) for k, v in c.get("checkboxes", {}).items()},
                verify=dict(c.get("verify", {})),
            )
            for idx, c in enumerate(parsed.get("config_changes", []))
        ]

        code_objs = [
            CodeObjectSpec(
                object_type=str(o["object_type"]).upper(),
                object_name=str(o["object_name"]).upper(),
                abap_package=str(o["abap_package"]).upper(),
                action=str(o.get("action", "edit")).lower(),
                description=str(o.get("description", "")),
            )
            for o in parsed.get("code_objects", [])
        ]

        deletions = [
            f"{str(d['object_type']).upper()}:{str(d['object_name']).upper()}"
            for d in parsed.get("code_deletions", [])
        ]

        raw_expiry = pkg.get("expires")
        expiry_iso = str(raw_expiry) if raw_expiry is not None else None
        values_section = parsed.get("values", {})
        allowed_extras = [str(item) for item in values_section.get("allowed", [])]

        obj = cls(
            id=str(pkg["id"]),
            title=str(pkg.get("title", pkg["id"])),
            description=str(pkg.get("description", "")),
            sid=str(pkg["sid"]).upper(),
            client=str(pkg["client"]).zfill(3),
            expires=expiry_iso,
            transactions=[str(t).upper() for t in pkg.get("transactions", [])],
            customizing_transport=transports.get("customizing"),
            workbench_transport=transports.get("workbench"),
            max_saves=int(pkg.get("max_saves", 1)),
            max_commands=int(pkg.get("max_commands", 300)),
            extra_values=allowed_extras,
            config_changes=cfg_changes,
            code_objects=code_objs,
            allow_delete=bool(gates.get("allow_delete", False)),
            code_deletions=deletions,
            require_atc=bool(gates.get("require_atc", True)),
            max_atc_priority=int(gates.get("max_atc_priority", 2)),
            require_unit_tests=bool(gates.get("require_unit_tests", True)),
            decisions=list(parsed.get("decisions", [])),
            stop_conditions=list(parsed.get("stop_conditions", {}).get("conditions", [])),
            path=Path(path),
            sha256=hashlib.sha256(raw_bytes).hexdigest(),
        )
        obj.validate()
        return obj

    def validate(self) -> None:
        if not self.config_changes and not self.code_objects and not self.code_deletions:
            raise ValueError("Package must declare at least one config_change, code_object, or code_deletion.")
        for label, tr in (
            ("customizing", self.customizing_transport),
            ("workbench", self.workbench_transport),
        ):
            if tr and not TRANSPORT_REQUEST_RE.match(tr):
                raise ValueError(f"transports.{label} '{tr}' is not a valid SAP transport request number.")
        if not (0 <= self.max_saves <= 50):
            raise ValueError("package.max_saves must be between 0 and 50.")
        for obj in self.code_objects:
            if obj.object_type not in ALLOWED_CODE_OBJECT_TYPES:
                raise ValueError(f"Unsupported code object_type: {obj.object_type}")
            if obj.action not in ("create", "edit", "upsert"):
                raise ValueError(f"Unsupported code action: {obj.action}")
        if self.code_deletions and not self.allow_delete:
            raise ValueError("code_deletions requires code_gates.allow_delete = true.")

    def has_expired(self, reference_date: date | None = None) -> bool:
        if not self.expires:
            return False
        current = reference_date if reference_date is not None else date.today()
        return current > date.fromisoformat(self.expires)

    def check_field_value(self, control_or_field: str, value: str, *, change_id: str | None = None) -> None:
        """Strictly bind text/dropdown/cell values to the specific field/column declared in the package."""
        fname = normalize_field_name(control_or_field)
        candidates = (
            [c for c in self.config_changes if c.id == change_id]
            if change_id
            else self.config_changes
        )
        if change_id and not candidates:
            raise PolicyViolation("UNKNOWN_CHANGE_ID", f"Change '{change_id}' not in package {self.id}.", halt=True)
        allowed_for_field: set[str] = set()
        for c in candidates:
            if fname in c.fields:
                allowed_for_field.add(c.fields[fname])
        if allowed_for_field:
            if value not in allowed_for_field:
                raise PolicyViolation(
                    "VALUE_NOT_APPROVED",
                    f"Field {fname} allows {sorted(allowed_for_field)}, not '{value}'.",
                    halt=True,
                )
            return
        if value not in set(self.extra_values):
            raise PolicyViolation(
                "VALUE_NOT_APPROVED",
                f"Value '{value}' for undeclared field '{fname}' is not approved in package {self.id}.",
                halt=True,
            )

    def check_checkbox_value(self, control_or_field: str, selected: bool, *, change_id: str | None = None) -> None:
        """Strictly bind boolean checkbox states to declared checkbox expectations."""
        fname = normalize_field_name(control_or_field)
        candidates = (
            [c for c in self.config_changes if c.id == change_id]
            if change_id
            else self.config_changes
        )
        allowed_states: set[bool] = set()
        for c in candidates:
            if fname in c.checkboxes:
                allowed_states.add(c.checkboxes[fname])
        if not allowed_states or bool(selected) not in allowed_states:
            raise PolicyViolation(
                "CHECKBOX_NOT_APPROVED",
                f"Checkbox {fname}={selected} is not declared in package {self.id}.",
                halt=True,
            )

    def check_code_object(self, object_type: str, object_name: str, *, action: str) -> CodeObjectSpec:
        otype, oname = object_type.upper(), object_name.upper()
        for spec in self.code_objects:
            if spec.object_type == otype and spec.object_name == oname:
                if action == "activate":
                    return spec
                if spec.action == "upsert" or spec.action == action:
                    return spec
                raise PolicyViolation(
                    "CODE_ACTION_NOT_APPROVED",
                    f"{otype} {oname} is approved for '{spec.action}', not '{action}'.",
                    halt=True,
                )
        raise PolicyViolation(
            "CODE_OBJECT_NOT_APPROVED",
            f"{otype} {oname} is not declared in package {self.id}.",
            halt=True,
        )

    def check_code_deletion(self, object_type: str, object_name: str) -> None:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if not self.allow_delete or key not in self.code_deletions:
            raise PolicyViolation(
                "DELETION_NOT_APPROVED",
                f"Deletion of {key} is forbidden unless explicitly approved in package {self.id}.",
                halt=True,
            )

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "sandbox": f"{self.sid}/{self.client}",
            "transactions": self.transactions,
            "customizing_transport": self.customizing_transport,
            "workbench_transport": self.workbench_transport,
            "max_saves": self.max_saves,
            "expires": self.expires,
            "sha256": self.sha256,
            "path": str(self.path),
            "config_changes": [c.__dict__ for c in self.config_changes],
            "code_objects": [o.__dict__ for o in self.code_objects],
            "allow_delete": self.allow_delete,
            "code_deletions": self.code_deletions,
            "code_gates": {
                "require_atc": self.require_atc,
                "max_atc_priority": self.max_atc_priority,
                "require_unit_tests": self.require_unit_tests,
            },
            "decisions": self.decisions,
            "stop_conditions": list(self.stop_conditions),
        }


class ApprovalStore:
    """File-locked, HMAC-signed human approval store living outside the agent workspace."""

    def __init__(self, state_dir: Path, signing_key: bytes):
        root = Path(state_dir)
        self.store_path = root / APPROVAL_STORE_FILENAME
        self.lock_path = root / APPROVAL_LOCK_FILENAME
        self.signing_key = signing_key

    def _read_raw(self) -> dict[str, Any]:
        if not self.store_path.exists():
            return {}
        content = self.store_path.read_text(encoding="utf-8")
        return json.loads(content)

    def _write_raw(self, data: dict[str, Any]) -> None:
        os.makedirs(self.store_path.parent, exist_ok=True)
        tmp = self.store_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.store_path)

    def approve(self, pkg: ChangePackage, note: str = "") -> dict[str, Any]:
        os.makedirs(self.lock_path.parent, exist_ok=True)
        with self.lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            data = self._read_raw()
            record = {
                "package_id": pkg.id,
                "sha256": pkg.sha256,
                "approved_by": getpass.getuser(),
                "approved_at": utcnow_iso(),
                "path": str(pkg.path),
                "note": note,
            }
            data[pkg.id] = seal(record, self.signing_key, purpose="approval")
            self._write_raw(data)
            return record

    def revoke(self, pkg_id: str) -> bool:
        os.makedirs(self.lock_path.parent, exist_ok=True)
        with self.lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            data = self._read_raw()
            removed = data.pop(pkg_id, None) is not None
            if removed:
                self._write_raw(data)
            return removed

    def get(self, pkg_id: str) -> dict[str, Any] | None:
        env = self._read_raw().get(pkg_id)
        if not env:
            return None
        try:
            return unseal(env, self.signing_key, expected_purpose="approval", check_expiry=False)
        except EnvelopeError:
            return {"tampered": True}

    def require(self, pkg: ChangePackage) -> dict[str, Any]:
        rec = self.get(pkg.id)
        if rec is None:
            raise PolicyViolation(
                "PACKAGE_NOT_APPROVED",
                f"Package {pkg.id} is not approved. A human must run: sapcc approve {pkg.path}",
            )
        if rec.get("tampered"):
            raise PolicyViolation(
                "APPROVAL_TAMPERED",
                f"Approval signature for {pkg.id} failed HMAC verification.",
                halt=True,
            )
        if rec["sha256"] != pkg.sha256:
            raise PolicyViolation(
                "PACKAGE_CHANGED",
                f"Package {pkg.id} hash changed after approval; re-approval required.",
                halt=True,
            )
        if pkg.has_expired():
            raise PolicyViolation(
                "PACKAGE_EXPIRED",
                f"Approval validity window for {pkg.id} closed after {pkg.expires}.",
            )
        return rec


def discover_packages(packages_dir: Path) -> dict[str, ChangePackage | str]:
    results: dict[str, ChangePackage | str] = {}
    root = Path(packages_dir)
    if not root.exists():
        return results
    for path in sorted(root.rglob("*.toml")):
        try:
            pkg = ChangePackage.load(path)
            results[pkg.id] = pkg
        except Exception as exc:
            results[f"invalid:{path.name}"] = f"{type(exc).__name__}: {exc}"
    return results
