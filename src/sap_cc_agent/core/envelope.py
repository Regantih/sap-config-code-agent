"""Domain-separated, versioned HMAC-SHA256 envelopes with key rotation (`kid`)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

ENVELOPE_VERSION = 1
ALLOWED_PURPOSES = frozenset({"cmd", "res", "hb", "approval", "audit"})
MAX_FUTURE_SKEW_S = 60.0


class EnvelopeError(Exception):
    """Raised when an envelope fails structural, version, timestamp, or MAC validation."""


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def derive_subkey(master_key: bytes, purpose: str, kid: str = "default") -> bytes:
    if purpose not in ALLOWED_PURPOSES:
        raise EnvelopeError(f"Unsupported key purpose: {purpose}")
    if len(master_key) < 32:
        raise EnvelopeError("Master signing key must be at least 32 bytes")
    info = f"sapcc:v{ENVELOPE_VERSION}:{purpose}:{kid}".encode()
    return hmac.new(master_key, info, hashlib.sha256).digest()


def generate_master_key(dest: Path) -> bytes:
    target = Path(dest).expanduser()
    os.makedirs(target.parent, exist_ok=True)
    key = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(str(target), flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(f"{key.hex()}\n")
    return key


def load_master_key(path: Path) -> bytes:
    raw_hex = Path(path).expanduser().read_text(encoding="utf-8").strip()
    try:
        key = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise EnvelopeError(f"Invalid hex signing key: {exc}") from exc
    if len(key) < 32:
        raise EnvelopeError("Master signing key must be at least 32 bytes")
    return key


def _encode_body(raw_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(raw_bytes).decode("ascii")


def _decode_body(encoded: str) -> bytes:
    return base64.urlsafe_b64decode(encoded.encode("ascii"))


def seal(
    payload: dict,
    master_key: bytes,
    *,
    purpose: str,
    kid: str = "default",
    ttl_seconds: float | None = None,
) -> dict:
    subkey = derive_subkey(master_key, purpose, kid)
    now = datetime.now(UTC)
    body = dict(payload)
    body.setdefault("issued_at", now.isoformat(timespec="milliseconds"))
    if ttl_seconds is not None:
        body["expires_at"] = (now + timedelta(seconds=ttl_seconds)).isoformat(
            timespec="milliseconds"
        )
    raw = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    header = f"v={ENVELOPE_VERSION}|p={purpose}|k={kid}|".encode("ascii")
    mac = hmac.new(subkey, header + raw, hashlib.sha256).hexdigest()
    return {
        "v": ENVELOPE_VERSION,
        "purpose": purpose,
        "kid": kid,
        "payload": _encode_body(raw),
        "hmac": mac,
    }


def unseal(
    envelope: dict,
    master_key: bytes,
    *,
    expected_purpose: str,
    keys_by_kid: dict[str, bytes] | None = None,
    check_expiry: bool = True,
) -> dict:
    if not isinstance(envelope, dict):
        raise EnvelopeError("Envelope must be a JSON object")
    if envelope.get("v") != ENVELOPE_VERSION:
        raise EnvelopeError(f"Unsupported envelope version: {envelope.get('v')}")
    purpose = envelope.get("purpose")
    if purpose != expected_purpose:
        raise EnvelopeError(f"Envelope purpose mismatch: expected {expected_purpose}, got {purpose}")
    kid = str(envelope.get("kid") or "default")
    key = (keys_by_kid or {}).get(kid, master_key)
    subkey = derive_subkey(key, expected_purpose, kid)
    try:
        raw = _decode_body(str(envelope["payload"]))
        claimed_mac = str(envelope["hmac"]).lower()
    except Exception as exc:
        raise EnvelopeError(f"Malformed envelope payload: {exc}") from exc
    header = f"v={ENVELOPE_VERSION}|p={expected_purpose}|k={kid}|".encode("ascii")
    expected_mac = hmac.new(subkey, header + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_mac, claimed_mac):
        raise EnvelopeError("Envelope HMAC verification failed")
    data = json.loads(raw.decode("utf-8"))
    now = datetime.now(UTC)
    if "issued_at" in data:
        issued = datetime.fromisoformat(str(data["issued_at"]))
        if (issued - now).total_seconds() > MAX_FUTURE_SKEW_S:
            raise EnvelopeError("Envelope issued_at exceeds allowed future clock skew")
    if check_expiry and "expires_at" in data:
        expires = datetime.fromisoformat(str(data["expires_at"]))
        if expires < now:
            raise EnvelopeError("Envelope has expired")
    return data
