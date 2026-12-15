"""In-memory mock SAP ADT backend for zero-SAP ABAP development, ATC, ABAP Unit & CTS testing."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any


class MockAdtBackend:
    """Simulates SAP ADT REST endpoints for CLAS, PROG, DDLS, BDEF, and SRVD objects."""

    def __init__(self, sid: str = "S4S", client: str = "100"):
        self.sid = sid.upper()
        self.client = str(client).zfill(3)
        self.objects: dict[str, dict[str, Any]] = {
            "CLAS:ZCL_EXISTING_UTIL": {
                "object_type": "CLAS",
                "object_name": "ZCL_EXISTING_UTIL",
                "abap_package": "ZDEV",
                "description": "Existing utility class",
                "source": (
                    "CLASS zcl_existing_util DEFINITION PUBLIC FINAL CREATE PUBLIC.\n"
                    "  PUBLIC SECTION.\n"
                    "    CLASS-METHODS get_version RETURNING VALUE(rv_ver) TYPE string.\n"
                    "ENDCLASS.\n"
                    "CLASS zcl_existing_util IMPLEMENTATION.\n"
                    "  METHOD get_version.\n"
                    "    rv_ver = '1.0.0'.\n"
                    "  ENDMETHOD.\n"
                    "ENDCLASS.\n"
                ),
                "active": True,
                "transport_request": f"{self.sid}K900201",
            }
        }
        self.transports: dict[str, dict[str, Any]] = {
            f"{self.sid}K900201": {"request": f"{self.sid}K900201", "kind": "workbench", "modifiable": True, "status": "D"},
            f"{self.sid}K900299": {"request": f"{self.sid}K900299", "kind": "workbench", "modifiable": False, "status": "R"},
        }

    def health(self) -> dict[str, Any]:
        return {"backend": "mock_adt", "online": True, "sid": self.sid, "client": self.client}

    def search_objects(self, query: str, object_type: str | None = None) -> list[dict[str, Any]]:
        q = query.strip().upper().replace("*", "")
        hits = []
        for obj in self.objects.values():
            if object_type and obj["object_type"] != object_type.upper():
                continue
            if not q or q in obj["object_name"] or q in obj["description"].upper():
                hits.append(
                    {
                        "object_type": obj["object_type"],
                        "object_name": obj["object_name"],
                        "abap_package": obj["abap_package"],
                        "description": obj["description"],
                        "active": obj["active"],
                    }
                )
        return hits

    def read_object(self, object_type: str, object_name: str) -> dict[str, Any]:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if key not in self.objects:
            raise KeyError(f"ADT object not found: {key}")
        return deepcopy(self.objects[key])

    def create_object(
        self,
        object_type: str,
        object_name: str,
        abap_package: str,
        description: str,
        source: str,
        transport_request: str,
    ) -> dict[str, Any]:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if key in self.objects:
            raise ValueError(f"ADT object already exists: {key}")
        self.objects[key] = {
            "object_type": object_type.upper(),
            "object_name": object_name.upper(),
            "abap_package": abap_package.upper(),
            "description": description,
            "source": source,
            "active": False,
            "transport_request": transport_request,
        }
        return {
            "status": "ok",
            "object_type": object_type.upper(),
            "object_name": object_name.upper(),
            "abap_package": abap_package.upper(),
            "transport_request": transport_request,
            "active": False,
        }

    def update_object(
        self, object_type: str, object_name: str, source: str, transport_request: str
    ) -> dict[str, Any]:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if key not in self.objects:
            raise KeyError(f"ADT object not found: {key}")
        self.objects[key]["source"] = source
        self.objects[key]["active"] = False
        self.objects[key]["transport_request"] = transport_request
        return {
            "status": "ok",
            "object_type": object_type.upper(),
            "object_name": object_name.upper(),
            "transport_request": transport_request,
            "active": False,
        }

    def syntax_check(self, object_type: str, object_name: str) -> dict[str, Any]:
        obj = self.read_object(object_type, object_name)
        src = obj["source"]
        errors: list[dict[str, str]] = []
        if not src.strip():
            errors.append({"type": "E", "line": "1", "text": "Source code is empty."})
        if "SYNTAX_ERROR" in src:
            errors.append({"type": "E", "line": "1", "text": "Simulated syntax error token found."})
        if object_type.upper() == "CLAS":
            if "CLASS " not in src.upper() or "ENDCLASS." not in src.upper():
                errors.append({"type": "E", "line": "1", "text": "CLAS source must contain CLASS ... ENDCLASS."})
        return {"passed": len(errors) == 0, "errors": errors, "messages": errors}

    def run_atc(self, object_type: str, object_name: str) -> dict[str, Any]:
        obj = self.read_object(object_type, object_name)
        src = obj["source"]
        findings: list[dict[str, Any]] = []
        if re.search(r"(?i)\bBREAK-POINT\b", src):
            findings.append({"priority": 1, "check_id": "SLIN_SEC_BP", "message": "Hardcoded BREAK-POINT is forbidden."})
        if re.search(r"(?i)CALL\s+'SYSTEM'", src):
            findings.append({"priority": 1, "check_id": "SLIN_SEC_OS", "message": "OS command execution CALL 'SYSTEM' is forbidden."})
        if re.search(r"(?i)SELECT\s+\*\s+FROM\s+\w+\s+INTO\s+TABLE\s+\w+\.", src):
            findings.append({"priority": 2, "check_id": "CI_SELECT_STAR", "message": "Unbounded SELECT * without WHERE clause."})
        if "TODO" in src:
            findings.append({"priority": 3, "check_id": "CI_INFO_TODO", "message": "Informational TODO comment present."})
        return {"findings": findings}

    def run_unit_tests(self, object_type: str, object_name: str) -> dict[str, Any]:
        obj = self.read_object(object_type, object_name)
        src = obj["source"]
        methods = re.findall(r"(?i)METHODS\s+(\w+)\s+FOR\s+TESTING", src)
        if not methods:
            methods = ["default_smoke_test"]
        failures: list[dict[str, Any]] = []
        if "FAIL_UNIT_TEST" in src or re.search(r"(?i)cl_abap_unit_assert=>fail", src):
            failures.append({"method": methods[0], "message": "Assertion failed in ABAP Unit test."})
        return {
            "passed": len(failures) == 0,
            "passed_count": len(methods) - len(failures),
            "total_count": len(methods),
            "methods": methods,
            "failures": failures,
        }

    def activate_object(self, object_type: str, object_name: str) -> dict[str, Any]:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if key not in self.objects:
            raise KeyError(f"ADT object not found: {key}")
        self.objects[key]["active"] = True
        return {"status": "ok", "object_type": object_type.upper(), "object_name": object_name.upper(), "active": True}

    def delete_object(self, object_type: str, object_name: str, transport_request: str) -> dict[str, Any]:
        key = f"{object_type.upper()}:{object_name.upper()}"
        if key not in self.objects:
            raise KeyError(f"ADT object not found: {key}")
        del self.objects[key]
        return {"status": "ok", "deleted": key, "transport_request": transport_request}

    def get_transport_info(self, request: str) -> dict[str, Any]:
        return deepcopy(
            self.transports.get(
                request,
                {"request": request, "kind": "workbench", "modifiable": False, "status": "UNKNOWN"},
            )
        )
