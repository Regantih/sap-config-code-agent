"""Real SAP S/4HANA Cloud OData v2/v4 HTTP backend and Business Accelerator Hub replicator.

Supports:
- API-key authentication (SAP Business Accelerator Hub sandbox, https://sandbox.api.sap.com, APIKey header)
- HTTP Basic authentication (SAP_ODATA_USER / SAP_ODATA_PASSWORD)
- OAuth2 Client Credentials flow (token_url + SAP_ODATA_CLIENT_ID / SAP_ODATA_CLIENT_SECRET)
- Automatic X-CSRF-Token fetch + cookie jar for writes
- OData $batch (multipart/mixed) requests and response parsing
- Server-driven paging (@odata.nextLink and d.__next)
- Exponential-backoff retries on transient HTTP/network errors
- ETag / If-Match optimistic concurrency control
- Real Hub sandbox master-data replication with PII masking
"""

from __future__ import annotations

import base64
import gzip
import http.cookiejar
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.policy import PolicyViolation
from ..core.sanitize import wrap_untrusted
from ..issue_mod.redactor import redact_record

DEFAULT_HUB_BASE_URL = "https://sandbox.api.sap.com"
_TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})

# SAP Business Accelerator Hub S/4HANA Cloud OData endpoints.
HUB_ENTITY_ENDPOINTS: dict[str, tuple[str, str]] = {
    "business_partner": (
        "API_BUSINESS_PARTNER",
        "/s4hanacloud/sap/opu/odata/sap/API_BUSINESS_PARTNER/A_BusinessPartner",
    ),
    "customer": (
        "API_BUSINESS_PARTNER",
        "/s4hanacloud/sap/opu/odata/sap/API_BUSINESS_PARTNER/A_Customer",
    ),
    "supplier": (
        "API_BUSINESS_PARTNER",
        "/s4hanacloud/sap/opu/odata/sap/API_BUSINESS_PARTNER/A_Supplier",
    ),
    "product": (
        "API_PRODUCT_SRV",
        "/s4hanacloud/sap/opu/odata/sap/API_PRODUCT_SRV/A_Product",
    ),
    "sales_order": (
        "API_SALES_ORDER_SRV",
        "/s4hanacloud/sap/opu/odata/sap/API_SALES_ORDER_SRV/A_SalesOrder",
    ),
}


def _decompress_body(raw: bytes, headers: dict[str, str]) -> bytes:
    """Decompress gzip/deflate HTTP payloads (SAP API Hub sends gzip)."""
    encoding = headers.get("content-encoding", "").lower()
    if "gzip" in encoding or raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    if "deflate" in encoding:
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
    return raw


class ODataError(Exception):
    """Raised on OData HTTP, protocol, or authentication errors."""

    def __init__(self, message: str, *, status_code: int | None = None, body: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.body = body


@dataclass
class ODataConfig:
    base_url: str = DEFAULT_HUB_BASE_URL
    auth_mode: str = "api_key"  # api_key | basic | oauth2
    api_key: str = ""
    username: str = ""
    password: str = ""
    oauth_token_url: str = ""
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    oauth_scope: str = ""
    sap_client: str = ""
    timeout_s: float = 30.0
    max_retries: int = 3
    retry_backoff_s: float = 0.5
    production_host_patterns: tuple[str, ...] = ("prod", "prd")


@dataclass
class BatchSubRequest:
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=lambda: {})
    body: dict[str, Any] | None = None


class ODataClient:
    """Real HTTP client for SAP S/4HANA OData v2 and v4 APIs."""

    def __init__(self, config: ODataConfig):
        self._guard_not_production(config.base_url, config.production_host_patterns)
        self.config = config
        self.base_url = config.base_url.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))
        self._csrf_token: str | None = None
        self._oauth_access_token: str | None = None
        self._oauth_expires_at: float = 0.0

    @staticmethod
    def _guard_not_production(url: str, prod_patterns: tuple[str, ...]) -> None:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        for pat in prod_patterns:
            if pat and pat.lower() in host:
                raise PolicyViolation(
                    "PRODUCTION_HOST_REFUSED",
                    f"OData host '{host}' matches production pattern '{pat}'; refused.",
                    halt=True,
                )

    def _obtain_oauth_token(self) -> str:
        now = time.monotonic()
        if self._oauth_access_token and now < self._oauth_expires_at - 30.0:
            return self._oauth_access_token
        if not self.config.oauth_token_url:
            raise ODataError("OAuth2 auth_mode requires oauth_token_url.")
        form_data: dict[str, str] = {"grant_type": "client_credentials"}
        if self.config.oauth_scope:
            form_data["scope"] = self.config.oauth_scope
        encoded = urllib.parse.urlencode(form_data).encode("utf-8")
        creds = base64.b64encode(
            f"{self.config.oauth_client_id}:{self.config.oauth_client_secret}".encode()
        ).decode("ascii")
        req = urllib.request.Request(
            self.config.oauth_token_url,
            data=encoded,
            headers={
                "Authorization": f"Basic {creds}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with self.opener.open(req, timeout=self.config.timeout_s) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise ODataError(f"OAuth2 token request failed ({exc.code}): {detail}", status_code=exc.code) from exc
        token = str(payload.get("access_token", ""))
        if not token:
            raise ODataError("OAuth2 token endpoint response did not include access_token.")
        expires_in = float(payload.get("expires_in", 3600))
        self._oauth_access_token = token
        self._oauth_expires_at = now + expires_in
        return token

    def _auth_headers(self) -> dict[str, str]:
        mode = self.config.auth_mode.lower()
        if mode == "api_key":
            key = self.config.api_key or os.environ.get("SAP_API_KEY", "")
            if not key:
                raise ODataError("SAP_API_KEY is required for api_key authentication.")
            return {"APIKey": key}
        if mode == "basic":
            user = self.config.username or os.environ.get("SAP_ODATA_USER", "")
            pwd = self.config.password or os.environ.get("SAP_ODATA_PASSWORD", "")
            if not user:
                raise ODataError("SAP_ODATA_USER is required for basic authentication.")
            raw = base64.b64encode(f"{user}:{pwd}".encode()).decode("ascii")
            return {"Authorization": f"Basic {raw}"}
        if mode == "oauth2":
            return {"Authorization": f"Bearer {self._obtain_oauth_token()}"}
        raise ODataError(f"Unsupported OData auth_mode: {self.config.auth_mode}")

    def _build_url(self, path_or_url: str, params: dict[str, str] | None = None) -> str:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            self._guard_not_production(path_or_url, self.config.production_host_patterns)
            url = path_or_url
        else:
            rel = path_or_url if path_or_url.startswith("/") else f"/{path_or_url}"
            url = f"{self.base_url}{rel}"
        query_items: dict[str, str] = {}
        if self.config.sap_client and "sap-client=" not in url:
            query_items["sap-client"] = self.config.sap_client
        if params:
            query_items.update(params)
        if query_items:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(query_items)}"
        return url

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: dict[str, str] | None = None,
        body: bytes | None = None,
        content_type: str = "application/json",
        accept: str = "application/json",
        extra_headers: dict[str, str] | None = None,
        csrf_path: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        url = self._build_url(path_or_url, params)
        headers: dict[str, str] = {"Accept": accept}
        headers.update(self._auth_headers())
        if body is not None:
            headers["Content-Type"] = content_type
        if method.upper() in ("POST", "PUT", "PATCH", "MERGE", "DELETE"):
            if not extra_headers or "X-CSRF-Token" not in extra_headers:
                headers["X-CSRF-Token"] = self.fetch_csrf(csrf_path or path_or_url)
        if extra_headers:
            headers.update(extra_headers)

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
            try:
                with self.opener.open(req, timeout=self.config.timeout_s) as resp:
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, resp_headers, _decompress_body(resp.read(), resp_headers)
            except urllib.error.HTTPError as exc:
                err_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                err_raw = _decompress_body(exc.read(), err_headers)
                err_body = err_raw.decode("utf-8", errors="replace")[:800]
                if exc.code in _TRANSIENT_HTTP_CODES and attempt < self.config.max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = float(retry_after) if (retry_after and retry_after.isdigit()) else self.config.retry_backoff_s * (2**attempt)
                    time.sleep(min(delay, 10.0))
                    attempt += 1
                    continue
                raise ODataError(
                    f"OData {method.upper()} {path_or_url} failed ({exc.code}): {err_body}",
                    status_code=exc.code,
                    body=err_body,
                ) from exc
            except urllib.error.URLError as exc:
                if attempt < self.config.max_retries:
                    time.sleep(self.config.retry_backoff_s * (2**attempt))
                    attempt += 1
                    continue
                raise ODataError(f"OData network error on {method.upper()} {path_or_url}: {exc.reason}") from exc

    def fetch_csrf(self, service_path: str) -> str:
        if self._csrf_token:
            return self._csrf_token
        _, headers, _ = self.request(
            "GET",
            service_path,
            params={"$top": "1"},
            extra_headers={"X-CSRF-Token": "Fetch"},
        )
        token = headers.get("x-csrf-token", "")
        if not token:
            # Some API-key sandboxes (like Hub) do not issue CSRF tokens on read-only endpoints.
            return "Fetch"
        self._csrf_token = token
        return token

    @staticmethod
    def extract_entities(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
        """Extract entity list and next-page link from OData v2 or v4 JSON."""
        if "value" in payload and isinstance(payload["value"], list):
            return list(payload["value"]), payload.get("@odata.nextLink")
        d = payload.get("d")
        if isinstance(d, dict):
            if "results" in d and isinstance(d["results"], list):
                return list(d["results"]), d.get("__next")
            return [d], None
        return ([payload] if payload else []), None

    @staticmethod
    def extract_etag(headers: dict[str, str], entity: dict[str, Any] | None = None) -> str | None:
        if headers.get("etag"):
            return headers["etag"]
        if isinstance(entity, dict):
            if entity.get("@odata.etag"):
                return str(entity["@odata.etag"])
            meta = entity.get("__metadata")
            if isinstance(meta, dict) and meta.get("etag"):
                return str(meta["etag"])
        return None

    def get_collection(
        self,
        path: str,
        *,
        top: int = 10,
        select: list[str] | None = None,
        filter_expr: str | None = None,
        max_pages: int = 5,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {"$top": str(top), "$format": "json"}
        if select:
            params["$select"] = ",".join(select)
        if filter_expr:
            params["$filter"] = filter_expr

        collected: list[dict[str, Any]] = []
        next_target: str | None = path
        next_params: dict[str, str] | None = params
        pages = 0
        while next_target and pages < max_pages:
            _, _, raw = self.request("GET", next_target, params=next_params)
            payload = json.loads(raw.decode("utf-8"))
            rows, next_link = self.extract_entities(payload)
            collected.extend(rows)
            pages += 1
            if not next_link or len(collected) >= top * max_pages:
                break
            next_target = next_link
            next_params = None
        return collected

    def get_entity(self, path: str) -> tuple[dict[str, Any], str | None]:
        _, headers, raw = self.request("GET", path, params={"$format": "json"})
        payload = json.loads(raw.decode("utf-8"))
        rows, _ = self.extract_entities(payload)
        entity = rows[0] if rows else {}
        return entity, self.extract_etag(headers, entity)

    def create_entity(self, path: str, payload: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        raw_body = json.dumps(payload).encode("utf-8")
        _, headers, raw = self.request("POST", path, body=raw_body, csrf_path=path)
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        rows, _ = self.extract_entities(parsed)
        entity = rows[0] if rows else parsed
        return entity, self.extract_etag(headers, entity if isinstance(entity, dict) else None)

    def patch_entity(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        etag: str | None = None,
        method: str = "PATCH",
    ) -> dict[str, Any]:
        extra = {"If-Match": etag or "*"}
        raw_body = json.dumps(payload).encode("utf-8")
        status, headers, raw = self.request(method, path, body=raw_body, extra_headers=extra, csrf_path=path)
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return {"status_code": status, "etag": headers.get("etag"), "body": parsed}

    def execute_batch(
        self,
        service_root: str,
        sub_requests: list[BatchSubRequest],
        *,
        use_changeset: bool = False,
    ) -> list[dict[str, Any]]:
        """Execute an OData multipart/mixed $batch request and parse sub-responses."""
        batch_boundary = f"batch_{uuid.uuid4().hex[:12]}"
        lines: list[str] = []

        def _append_http_part(req: BatchSubRequest, boundary: str) -> None:
            lines.append(f"--{boundary}")
            lines.append("Content-Type: application/http")
            lines.append("Content-Transfer-Encoding: binary")
            lines.append("")
            lines.append(f"{req.method.upper()} {req.path} HTTP/1.1")
            lines.append("Accept: application/json")
            for hk, hv in req.headers.items():
                lines.append(f"{hk}: {hv}")
            if req.body is not None:
                encoded_body = json.dumps(req.body)
                lines.append("Content-Type: application/json")
                lines.append(f"Content-Length: {len(encoded_body.encode('utf-8'))}")
                lines.append("")
                lines.append(encoded_body)
            else:
                lines.append("")

        if use_changeset:
            cs_boundary = f"changeset_{uuid.uuid4().hex[:12]}"
            lines.append(f"--{batch_boundary}")
            lines.append(f"Content-Type: multipart/mixed; boundary={cs_boundary}")
            lines.append("")
            for sub in sub_requests:
                _append_http_part(sub, cs_boundary)
            lines.append(f"--{cs_boundary}--")
        else:
            for sub in sub_requests:
                _append_http_part(sub, batch_boundary)
        lines.append(f"--{batch_boundary}--")
        body_bytes = "\r\n".join(lines).encode("utf-8")

        batch_path = f"{service_root.rstrip('/')}/$batch"
        _, resp_headers, raw = self.request(
            "POST",
            batch_path,
            body=body_bytes,
            content_type=f"multipart/mixed; boundary={batch_boundary}",
            accept="multipart/mixed",
            csrf_path=service_root,
        )
        return self.parse_batch_response(raw.decode("utf-8", errors="replace"), resp_headers.get("content-type", ""))

    @staticmethod
    def parse_batch_response(raw_text: str, content_type: str = "") -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        boundary = ""
        for part in content_type.split(";"):
            part = part.strip()
            if part.lower().startswith("boundary="):
                boundary = part.split("=", 1)[1].strip('"')
                break
        chunks = raw_text.split(f"--{boundary}") if boundary else [raw_text]
        for chunk in chunks:
            if "HTTP/1." not in chunk:
                continue
            http_start = chunk.index("HTTP/1.")
            http_block = chunk[http_start:].strip()
            head, _, body = http_block.partition("\r\n\r\n")
            if not body and "\n\n" in http_block:
                head, _, body = http_block.partition("\n\n")
            status_line = head.splitlines()[0]
            parts = status_line.split()
            code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            parsed_body: Any = body.strip()
            if parsed_body.startswith("{") or parsed_body.startswith("["):
                try:
                    parsed_body = json.loads(parsed_body)
                except json.JSONDecodeError:
                    pass
            results.append({"status_code": code, "body": parsed_body})
        return results


class ODataConfigBackend:
    """ConfigBackend implementation backed by a real SAP S/4HANA OData v2/v4 endpoint."""

    def __init__(
        self,
        client: ODataClient,
        *,
        sid: str = "S4H",
        sap_client: str = "100",
        state_dir: Path | None = None,
    ):
        self.client = client
        self.sid = sid.upper()
        self.sap_client = str(sap_client).zfill(3)
        self.state_dir = state_dir
        self.assigned_transports: list[str] = []

    def health(self) -> dict[str, Any]:
        return {
            "backend": "odata",
            "online": True,
            "base_url": self.client.base_url,
            "auth_mode": self.client.config.auth_mode,
            "sid": self.sid,
            "client": self.sap_client,
        }

    def list_sessions(self) -> list[dict[str, Any]]:
        return [
            {
                "sid": self.sid,
                "client": self.sap_client,
                "title": f"OData API Session ({self.sid}/{self.sap_client})",
                "host": urllib.parse.urlparse(self.client.base_url).hostname or "",
                "mode": "odata",
            }
        ]

    def select_session(self, sid: str, client: str) -> dict[str, Any]:
        self.sid = sid.upper()
        self.sap_client = str(client).zfill(3)
        return {"sid": self.sid, "client": self.sap_client, "title": f"OData ({self.sid}/{self.sap_client})"}

    def read_screen(self, window: str = "wnd[0]") -> dict[str, Any]:
        return {
            "window": window,
            "title": f"OData API ({self.sid}/{self.sap_client})",
            "tcode": "ODATA",
            "fields": {},
            "statusbar": {"type": "S", "text": "OData backend active (no GUI dynpro)."},
            "windows": [window],
        }

    def start_transaction(self, tcode: str, *, allow_leave: bool) -> dict[str, Any]:
        raise PolicyViolation(
            "GUI_NOT_SUPPORTED_ON_ODATA",
            f"Transaction '{tcode}' requires SAP GUI backend; use sap_cfg_apply_api with OData backend.",
        )

    def execute_batch(self, steps: list[dict[str, Any]], *, allow_save: bool) -> dict[str, Any]:
        raise PolicyViolation(
            "GUI_NOT_SUPPORTED_ON_ODATA",
            "Dynpro GUI batches require the Windows SAP GUI backend; use sap_cfg_apply_api with OData.",
        )

    def _resolve_api_path(self, api_target: str, key: str | None = None) -> str:
        target = api_target
        if target.startswith("odata:"):
            target = target[len("odata:") :]
        if not target.startswith("/"):
            target = f"/{target}"
        if key:
            if "(" in key and key.endswith(")"):
                return f"{target}{key}"
            quoted = urllib.parse.quote(key, safe="")
            return f"{target}('{quoted}')"
        return target

    def apply_api_config(
        self, api_target: str, key: str, fields: dict[str, str], checkboxes: dict[str, bool]
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {**fields, **checkboxes}
        entity_path = self._resolve_api_path(api_target, key)
        try:
            _, etag = self.client.get_entity(entity_path)
            res = self.client.patch_entity(entity_path, payload, etag=etag)
            return {
                "status": "ok",
                "saved": True,
                "api_target": api_target,
                "key": key,
                "operation": "PATCH",
                "etag": res.get("etag"),
                "data": wrap_untrusted(res.get("body", {}), provenance=f"odata:{api_target}"),
            }
        except ODataError as exc:
            if exc.status_code == 404:
                collection_path = self._resolve_api_path(api_target)
                created, etag = self.client.create_entity(collection_path, payload)
                return {
                    "status": "ok",
                    "saved": True,
                    "api_target": api_target,
                    "key": key,
                    "operation": "POST",
                    "etag": etag,
                    "data": wrap_untrusted(created, provenance=f"odata:{api_target}"),
                }
            raise

    def read_api_config(self, api_target: str, key: str) -> dict[str, Any]:
        entity_path = self._resolve_api_path(api_target, key)
        entity, etag = self.client.get_entity(entity_path)
        return {
            "found": bool(entity),
            "etag": etag,
            "fields": entity,
            "checkboxes": {},
        }

    def assign_transport(self, request: str) -> dict[str, Any]:
        self.assigned_transports.append(request)
        return {
            "status": "ok",
            "transport_request": request,
            "action": "assigned_only",
            "released": False,
        }

    def command_ledger_status(self, command_id: str) -> dict[str, Any]:
        return {"command_id": command_id, "outcome": "not_executed"}


def replicate_hub_master_data(
    client: ODataClient,
    *,
    output_dir: Path,
    entities: list[str] | None = None,
    top: int = 5,
) -> dict[str, Any]:
    """Pull real sample records from SAP Business Accelerator Hub sandbox, mask PII, and store JSON."""
    selected = entities or list(HUB_ENTITY_ENDPOINTS.keys())
    unknown = [e for e in selected if e not in HUB_ENTITY_ENDPOINTS]
    if unknown:
        raise ValueError(f"Unknown Hub entities: {unknown}. Allowed: {sorted(HUB_ENTITY_ENDPOINTS)}")

    counts: dict[str, int] = {}
    datasets: dict[str, list[dict[str, Any]]] = {}
    errors: dict[str, str] = {}

    for entity_name in selected:
        service_name, path = HUB_ENTITY_ENDPOINTS[entity_name]
        try:
            raw_rows = client.get_collection(path, top=top, max_pages=1)
        except ODataError as exc:
            errors[entity_name] = str(exc)
            continue
        masked_rows = [
            redact_record(row, entity=entity_name, index=idx, counts=counts)
            for idx, row in enumerate(raw_rows, 1)
        ]
        datasets[entity_name] = masked_rows

    os.makedirs(output_dir, exist_ok=True)
    dataset_id = f"hub-md-{uuid.uuid4().hex[:8]}"
    out_path = output_dir / f"{dataset_id}.json"
    bundle = {
        "dataset_id": dataset_id,
        "source": client.base_url,
        "entities": datasets,
        "record_counts": {k: len(v) for k, v in datasets.items()},
        "pii_redactions": counts,
        "errors": errors,
    }
    out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "status": "ok" if datasets else "error",
        "dataset_id": dataset_id,
        "dataset_path": str(out_path),
        "record_counts": bundle["record_counts"],
        "pii_redactions": counts,
        "errors": errors,
    }
