"""Real SAP ADT REST HTTP client (/sap/bc/adt/...) using Python stdlib only.

Supports CSRF token fetch, session cookies, object lock/unlock with try/finally cleanup,
CLAS/PROG/DDLS/BDEF/SRVD source operations, syntax check, ATC, ABAP Unit, activation,
and read-only CTS transport inspection. Never implements transport release or import.
"""

from __future__ import annotations

import base64
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

ADT_OBJECT_URIS = {
    "CLAS": "/sap/bc/adt/oo/classes/{name}",
    "PROG": "/sap/bc/adt/programs/programs/{name}",
    "DDLS": "/sap/bc/adt/ddic/ddl/sources/{name}",
    "BDEF": "/sap/bc/adt/bo/behaviordefinitions/{name}",
    "SRVD": "/sap/bc/adt/ddic/srvd/sources/{name}",
}

ADT_CREATE_URIS = {
    "CLAS": "/sap/bc/adt/oo/classes",
    "PROG": "/sap/bc/adt/programs/programs",
    "DDLS": "/sap/bc/adt/ddic/ddl/sources",
    "BDEF": "/sap/bc/adt/bo/behaviordefinitions",
    "SRVD": "/sap/bc/adt/ddic/srvd/sources",
}


class AdtHttpError(Exception):
    """Raised when an ADT REST call returns an HTTP or protocol error."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class HttpAdtBackend:
    def __init__(
        self,
        base_url: str,
        client: str,
        *,
        username: str = "",
        password: str = "",
        bearer_token: str = "",
        timeout_s: float = 30.0,
        verify_ssl: bool = True,
        production_host_patterns: tuple[str, ...] = ("prod", "prd"),
    ):
        host = (urllib.parse.urlparse(base_url).hostname or "").lower()
        for pat in production_host_patterns:
            if pat and pat.lower() in host:
                raise AdtHttpError(
                    f"Refused ADT connection to host '{host}' matching production pattern '{pat}'."
                )
        self.base_url = base_url.rstrip("/")
        self.client = str(client).zfill(3)
        self.username = username
        self.password = password
        self.bearer_token = bearer_token
        self.timeout_s = timeout_s
        self.cookies = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if not verify_ssl:
            import ssl

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)
        self._csrf_token: str | None = None

    def _auth_header(self) -> str | None:
        if self.bearer_token:
            return f"Bearer {self.bearer_token}"
        if self.username:
            raw = f"{self.username}:{self.password}".encode()
            return "Basic " + base64.b64encode(raw).decode("ascii")
        return None

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str = "application/xml",
        accept: str = "*/*",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        sep = "&" if "?" in path else "?"
        url = f"{self.base_url}{path}{sep}sap-client={urllib.parse.quote(self.client)}"
        headers = {"Accept": accept, "X-sap-adt-sessiontype": "stateful"}
        auth = self._auth_header()
        if auth:
            headers["Authorization"] = auth
        if body is not None:
            headers["Content-Type"] = content_type
        if method in ("POST", "PUT", "DELETE"):
            headers["X-CSRF-Token"] = self._ensure_csrf()
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=self.timeout_s) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise AdtHttpError(
                f"ADT {method} {path} failed ({exc.code}): {detail}",
                status_code=exc.code,
            ) from exc

    def _ensure_csrf(self) -> str:
        if self._csrf_token:
            return self._csrf_token
        _, headers, _ = self._request(
            "GET", "/sap/bc/adt/discovery", extra_headers={"X-CSRF-Token": "Fetch"}
        )
        token = headers.get("X-CSRF-Token") or headers.get("x-csrf-token")
        if not token:
            raise AdtHttpError("SAP ADT did not return an X-CSRF-Token header.")
        self._csrf_token = token
        return token

    def _object_uri(self, object_type: str, object_name: str) -> str:
        tmpl = ADT_OBJECT_URIS[object_type.upper()]
        return tmpl.format(name=urllib.parse.quote(object_name.lower()))

    def _lock(self, uri: str) -> str:
        _, _, data = self._request("POST", f"{uri}?_action=LOCK&accessMode=MODIFY")
        root = ET.fromstring(data)
        handle = root.findtext(".//LOCK_HANDLE")
        if not handle:
            raise AdtHttpError(f"ADT lock response for {uri} did not contain LOCK_HANDLE.")
        return handle

    def _unlock(self, uri: str, lock_handle: str) -> None:
        self._request("POST", f"{uri}?_action=UNLOCK&lockHandle={urllib.parse.quote(lock_handle)}")

    def health(self) -> dict[str, Any]:
        status, _, _ = self._request("GET", "/sap/bc/adt/discovery")
        return {"backend": "http_adt", "online": status == 200, "base_url": self.base_url, "client": self.client}

    def search_objects(self, query: str, object_type: str | None = None) -> list[dict[str, Any]]:
        q = urllib.parse.quote(query)
        path = f"/sap/bc/adt/repository/informationsystem/search?operation=quickSearch&query={q}&maxResults=50"
        if object_type:
            path += f"&objectType={urllib.parse.quote(object_type.upper())}"
        _, _, data = self._request("GET", path)
        root = ET.fromstring(data)
        results = []
        for elem in root.iter():
            if elem.tag.endswith("objectReference"):
                results.append(
                    {
                        "object_type": elem.attrib.get("{http://www.sap.com/adt/core}type", ""),
                        "object_name": elem.attrib.get("{http://www.sap.com/adt/core}name", ""),
                        "abap_package": elem.attrib.get("{http://www.sap.com/adt/core}packageName", ""),
                        "description": elem.attrib.get("{http://www.sap.com/adt/core}description", ""),
                    }
                )
        return results

    def read_object(self, object_type: str, object_name: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        _, _, src_bytes = self._request("GET", f"{uri}/source/main", accept="text/plain")
        active = True
        try:
            _, _, meta_bytes = self._request("GET", uri, accept="application/xml")
            meta_root = ET.fromstring(meta_bytes)
            ver = meta_root.attrib.get("{http://www.sap.com/adt/core}version", "active")
            active = ver.lower() != "inactive"
        except (AdtHttpError, ET.ParseError):
            active = True
        return {
            "object_type": object_type.upper(),
            "object_name": object_name.upper(),
            "uri": uri,
            "source": src_bytes.decode("utf-8", errors="replace"),
            "active": active,
        }

    def create_object(
        self,
        object_type: str,
        object_name: str,
        abap_package: str,
        description: str,
        source: str,
        transport_request: str,
    ) -> dict[str, Any]:
        otype, oname = object_type.upper(), object_name.upper()
        pkg_upper = abap_package.upper()
        base_create = ADT_CREATE_URIS[otype]
        create_uri = (
            f"{base_create}?corrNr={urllib.parse.quote(transport_request)}"
            if transport_request and pkg_upper != "$TMP"
            else base_create
        )
        esc_desc = (
            description.replace("&", "&amp;")
            .replace('"', "&quot;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        if otype == "CLAS":
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<class:abapClass xmlns:class="http://www.sap.com/adt/oo/classes" '
                f'xmlns:adtcore="http://www.sap.com/adt/core" '
                f'adtcore:type="CLAS/OC" adtcore:name="{oname}" adtcore:description="{esc_desc}" '
                f'class:final="true" class:visibility="public">'
                f'<adtcore:packageRef adtcore:name="{pkg_upper}"/>'
                f"</class:abapClass>"
            ).encode()
            ctype = "application/vnd.sap.adt.oo.classes.v4+xml"
        elif otype == "PROG":
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<program:abapProgram xmlns:program="http://www.sap.com/adt/programs/programs" '
                f'xmlns:adtcore="http://www.sap.com/adt/core" '
                f'adtcore:type="PROG/P" adtcore:name="{oname}" adtcore:description="{esc_desc}">'
                f'<adtcore:packageRef adtcore:name="{pkg_upper}"/>'
                f"</program:abapProgram>"
            ).encode()
            ctype = "application/vnd.sap.adt.programs.programs.v2+xml"
        else:
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<adtcore:object xmlns:adtcore="http://www.sap.com/adt/core" '
                f'adtcore:type="{otype}" adtcore:name="{oname}" adtcore:description="{esc_desc}">'
                f'<adtcore:packageRef adtcore:name="{pkg_upper}"/>'
                f"</adtcore:object>"
            ).encode()
            ctype = "application/xml"
        self._request("POST", create_uri, body=xml, content_type=ctype)
        return self.update_object(otype, oname, source, transport_request)

    def update_object(
        self, object_type: str, object_name: str, source: str, transport_request: str
    ) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        handle = self._lock(uri)
        try:
            put_uri = f"{uri}/source/main?lockHandle={urllib.parse.quote(handle)}"
            if transport_request:
                put_uri += f"&corrNr={urllib.parse.quote(transport_request)}"
            self._request("PUT", put_uri, body=source.encode("utf-8"), content_type="text/plain; charset=utf-8")
        finally:
            self._unlock(uri, handle)
        return {
            "status": "ok",
            "object_type": object_type.upper(),
            "object_name": object_name.upper(),
            "transport_request": transport_request,
            "active": False,
        }

    def syntax_check(self, object_type: str, object_name: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        body = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<chkrun:checkObjectList xmlns:chkrun="http://www.sap.com/adt/checkrun" '
            f'xmlns:adtcore="http://www.sap.com/adt/core">'
            f'<chkrun:checkObject adtcore:uri="{uri}" chkrun:version="inactive"/>'
            f"</chkrun:checkObjectList>"
        ).encode()
        _, _, data = self._request(
            "POST", "/sap/bc/adt/checkruns?reporters=abapCheckRun", body=body
        )
        root = ET.fromstring(data)
        messages = []
        for elem in root.iter():
            if elem.tag.endswith("checkMessage"):
                messages.append(
                    {
                        "type": elem.attrib.get("type", ""),
                        "text": elem.attrib.get("shortText", ""),
                        "line": elem.attrib.get("line", ""),
                    }
                )
        errors = [m for m in messages if m["type"].upper() in ("E", "A")]
        return {"passed": len(errors) == 0, "errors": errors, "messages": messages}

    def run_atc(self, object_type: str, object_name: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        body = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<atc:run xmlns:atc="http://www.sap.com/adt/atc" maximumVerdicts="100">'
            f'<objectSets xmlns:adtcore="http://www.sap.com/adt/core">'
            f'<objectSet kind="inclusive"><adtcore:objectReferences>'
            f'<adtcore:objectReference adtcore:uri="{uri}"/>'
            f"</adtcore:objectReferences></objectSet></objectSets></atc:run>"
        ).encode()
        _, _, data = self._request("POST", "/sap/bc/adt/atc/runs", body=body)
        root = ET.fromstring(data)
        findings = []
        for elem in root.iter():
            if elem.tag.endswith("finding"):
                findings.append(
                    {
                        "priority": int(elem.attrib.get("priority", "3")),
                        "check_id": elem.attrib.get("checkId", ""),
                        "message": elem.attrib.get("messageTitle", ""),
                    }
                )
        return {"findings": findings}

    def run_unit_tests(self, object_type: str, object_name: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        body = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<aunit:runConfiguration xmlns:aunit="http://www.sap.com/adt/aunit">'
            f'<adtcore:objectSets xmlns:adtcore="http://www.sap.com/adt/core">'
            f'<objectSet kind="inclusive"><adtcore:objectReferences>'
            f'<adtcore:objectReference adtcore:uri="{uri}"/>'
            f"</adtcore:objectReferences></objectSet></adtcore:objectSets>"
            f"</aunit:runConfiguration>"
        ).encode()
        _, _, data = self._request("POST", "/sap/bc/adt/abapunit/testruns", body=body)
        root = ET.fromstring(data)
        failures = []
        passed_count = 0
        for elem in root.iter():
            if elem.tag.endswith("testMethod"):
                alerts = [c for c in elem.iter() if c.tag.endswith("alert")]
                if alerts:
                    failures.append({"method": elem.attrib.get("name", ""), "alerts": len(alerts)})
                else:
                    passed_count += 1
        return {"passed": len(failures) == 0, "passed_count": passed_count, "failures": failures}

    def activate_object(self, object_type: str, object_name: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        body = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">'
            f'<adtcore:objectReference adtcore:uri="{uri}" adtcore:name="{object_name.upper()}"/>'
            f"</adtcore:objectReferences>"
        ).encode()
        self._request("POST", "/sap/bc/adt/activation?method=activate&preauditRequested=true", body=body)
        return {"status": "ok", "object_type": object_type.upper(), "object_name": object_name.upper(), "active": True}

    def delete_object(self, object_type: str, object_name: str, transport_request: str) -> dict[str, Any]:
        uri = self._object_uri(object_type, object_name)
        handle = self._lock(uri)
        try:
            del_uri = (
                f"{uri}?lockHandle={urllib.parse.quote(handle)}"
                f"&corrNr={urllib.parse.quote(transport_request)}"
            )
            self._request("DELETE", del_uri)
        finally:
            try:
                self._unlock(uri, handle)
            except AdtHttpError:
                pass
        return {"status": "ok", "deleted": f"{object_type.upper()}:{object_name.upper()}"}

    def get_transport_info(self, request: str) -> dict[str, Any]:
        _, _, data = self._request("GET", f"/sap/bc/adt/cts/transportrequests/{urllib.parse.quote(request)}")
        root = ET.fromstring(data)
        status = root.attrib.get("{http://www.sap.com/cts/adt/tm}status", "D")
        return {"request": request, "modifiable": status == "D", "status": status}
