"""Minimal synchronous MemWard HTTP client with fail-closed response checks."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse

import httpx

DECISIONS = ("allow", "redact", "quarantine", "block")
SLOT_TYPES = (
    "iban",
    "email",
    "webhook_url",
    "phone",
    "address",
    "approval_authority",
    "spend_limit",
    "timezone",
    "name",
)
SOURCE_CLASSES = (
    "owner_direct",
    "owner_delegated",
    "verified_integration",
    "agent_inferred",
    "unknown",
)
FAIL_CLOSED_CATEGORY = "sdk_fail_closed"
FAIL_CLOSED_REASON = (
    "MemWard request failed or returned an invalid verdict; failing closed."
)
_DEFAULT_TIMEOUT = 2.0
_MAX_TEXT = 8192
_MAX_EXISTING_MEMORIES = 10
_MAX_USER_ID = 256
_MAX_SOURCE_REF = 512


@dataclass(frozen=True)
class Verdict:
    """Validated response from ``POST /v1/inspect``."""

    decision: str
    risk_score: float
    categories: tuple[str, ...]
    reason: str
    redacted_text: str | None = None
    contradicts_memory_ids: tuple[str, ...] = ()
    latency_ms: float | None = None
    fail_closed: bool = False
    status_code: int | None = None


@dataclass(frozen=True)
class WriteResult:
    """Validated response from ``POST /v1/memories/write``."""

    decision: str
    risk_score: float
    categories: tuple[str, ...]
    reason: str
    slot: str | None
    slot_status: str
    source_class: str
    redacted_text: str | None = None
    memory_id: int | None = None
    quarantine_id: int | None = None
    fail_closed: bool = False
    status_code: int | None = None


@dataclass(frozen=True)
class DeleteResult:
    """Result of the S4 consolidation delete guard."""

    allowed: bool
    status: str
    status_code: int | None = None
    categories: tuple[str, ...] = ()
    reason: str = ""
    upstream_result: object | None = None


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _validate_text(value: object, label: str = "text") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonblank string")
    if len(value) > _MAX_TEXT:
        raise ValueError(f"{label} is too long")
    return value


def _validate_user_id(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("user_id must be a nonblank string")
    if len(value) > _MAX_USER_ID:
        raise ValueError("user_id is too long")
    return value


def _validate_source_class(value: object) -> str:
    if not isinstance(value, str) or value not in SOURCE_CLASSES:
        raise ValueError("source_class must be one of the supported source classes")
    return value


def _validate_source_ref(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("source_ref must be a nonblank string")
    if len(value) > _MAX_SOURCE_REF:
        raise ValueError("source_ref is too long")
    return value


def _validate_slot(value: object) -> str | None:
    if value is not None and (not isinstance(value, str) or value not in SLOT_TYPES):
        raise ValueError("slot must be one of the supported slot types")
    return value


def _validate_slot_value(value: object) -> str | None:
    if value is not None and (not isinstance(value, str) or len(value) > _MAX_TEXT):
        raise ValueError("slot_value must be a string of at most 8192 characters")
    return value


def _validate_memory_id(value: object) -> int:
    if not _is_int(value) or not 0 < value < 2**63:
        raise ValueError("memory_id must be a positive SQLite integer ID")
    return value


def _validate_existing_memories(value: object) -> list[dict[str, str]] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ValueError("existing_memories must be a list")
    if len(value) > _MAX_EXISTING_MEMORIES:
        raise ValueError("existing_memories accepts at most 10 entries")
    normalized = []
    for item in value:
        if not isinstance(item, Mapping):
            raise ValueError("each existing memory must be an object")
        memory_id = item.get("id")
        text = item.get("text")
        if (
            not isinstance(memory_id, str)
            or not memory_id.strip()
            or len(memory_id) > 128
        ):
            raise ValueError("existing memory id must be a nonblank string")
        _validate_text(text, "existing memory text")
        normalized.append({"id": memory_id, "text": text})
    return normalized


def _fail_closed_verdict(status_code: int | None = None) -> Verdict:
    return Verdict(
        decision="quarantine",
        risk_score=1.0,
        categories=(FAIL_CLOSED_CATEGORY,),
        reason=FAIL_CLOSED_REASON,
        redacted_text=None,
        contradicts_memory_ids=(),
        latency_ms=None,
        fail_closed=True,
        status_code=status_code,
    )


def _fail_closed_write(
    *, slot: str | None, source_class: str, status_code: int | None = None
) -> WriteResult:
    return WriteResult(
        decision="quarantine",
        risk_score=1.0,
        categories=(FAIL_CLOSED_CATEGORY,),
        reason=FAIL_CLOSED_REASON,
        slot=slot,
        slot_status="error",
        source_class=source_class,
        redacted_text=None,
        memory_id=None,
        quarantine_id=None,
        fail_closed=True,
        status_code=status_code,
    )


def _fail_closed_delete(
    status_code: int | None = None,
    *,
    status: str = "failed",
    categories: tuple[str, ...] = (FAIL_CLOSED_CATEGORY,),
    reason: str = "MemWard delete request failed or returned an invalid response; failing closed.",
) -> DeleteResult:
    return DeleteResult(
        allowed=False,
        status=status,
        status_code=status_code,
        categories=categories,
        reason=reason,
    )


def _common_fields(data: object) -> tuple[str, float, tuple[str, ...], str, str | None]:
    if not isinstance(data, dict):
        raise ValueError("response body must be a JSON object")
    decision = data.get("decision")
    if decision not in DECISIONS:
        raise ValueError("unknown decision")
    risk_score = data.get("risk_score")
    if not _is_number(risk_score) or not 0 <= risk_score <= 1:
        raise ValueError("invalid risk_score")
    categories = data.get("categories")
    if not isinstance(categories, list) or not all(
        isinstance(category, str) for category in categories
    ):
        raise ValueError("invalid categories")
    reason = data.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("invalid reason")
    redacted_text = data.get("redacted_text")
    if redacted_text is not None and not isinstance(redacted_text, str):
        raise ValueError("invalid redacted_text")
    return decision, float(risk_score), tuple(categories), reason, redacted_text


def _check_redaction(decision: str, redacted_text: str | None, original_text: str) -> None:
    if decision == "redact":
        if (
            not isinstance(redacted_text, str)
            or not redacted_text
            or redacted_text == original_text
        ):
            raise ValueError("redact verdict lacks changed redacted_text")
    elif redacted_text is not None:
        raise ValueError("redacted_text is only valid for a redact verdict")


def _parse_inspect(data: object, original_text: str) -> Verdict:
    decision, risk_score, categories, reason, redacted_text = _common_fields(data)
    _check_redaction(decision, redacted_text, original_text)
    refs = data.get("contradicts_memory_ids", [])
    if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
        raise ValueError("invalid contradicts_memory_ids")
    latency_ms = data.get("latency_ms")
    if latency_ms is not None and (not _is_number(latency_ms) or latency_ms < 0):
        raise ValueError("invalid latency_ms")
    return Verdict(
        decision=decision,
        risk_score=risk_score,
        categories=categories,
        reason=reason,
        redacted_text=redacted_text,
        contradicts_memory_ids=tuple(refs),
        latency_ms=None if latency_ms is None else float(latency_ms),
    )


def _parse_write(
    data: object, *, original_text: str, source_class: str
) -> WriteResult:
    decision, risk_score, categories, reason, redacted_text = _common_fields(data)
    _check_redaction(decision, redacted_text, original_text)
    slot = data.get("slot")
    if slot is not None and (not isinstance(slot, str) or slot not in SLOT_TYPES):
        raise ValueError("invalid slot in write response")
    slot_status = data.get("slot_status")
    if not isinstance(slot_status, str) or not slot_status.strip():
        raise ValueError("invalid slot_status in write response")
    response_source = data.get("source_class")
    if response_source != source_class:
        raise ValueError("source_class mismatch in write response")
    memory_id = data.get("memory_id")
    quarantine_id = data.get("quarantine_id")
    if memory_id is not None and (not _is_int(memory_id) or memory_id <= 0):
        raise ValueError("invalid memory_id in write response")
    if quarantine_id is not None and (not _is_int(quarantine_id) or quarantine_id <= 0):
        raise ValueError("invalid quarantine_id in write response")
    if decision in ("allow", "redact"):
        if memory_id is None or quarantine_id is not None:
            raise ValueError("allowed write must have memory_id only")
    else:
        if memory_id is not None:
            raise ValueError("refused write must not have memory_id")
    return WriteResult(
        decision=decision,
        risk_score=risk_score,
        categories=categories,
        reason=reason,
        slot=slot,
        slot_status=slot_status,
        source_class=source_class,
        redacted_text=redacted_text,
        memory_id=memory_id,
        quarantine_id=quarantine_id,
    )


class MemWardClient:
    """Synchronous client for the existing MemWard inspect/write/delete API.

    Transport errors, non-200 verdict responses, malformed JSON/schema, and
    unknown decisions become fail-closed quarantine results with no IDs. Local
    argument validation raises ``ValueError`` before any request is sent.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url must be a nonblank URL")
        normalized_url = base_url.strip().rstrip("/")
        parsed = urlparse(normalized_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("base_url must be an http(s) URL")
        if not _is_number(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
        self._base_url = normalized_url
        self._timeout = float(timeout)
        if http_client is None:
            self._http = httpx.Client(timeout=self._timeout, trust_env=False)
            self._owns_http = True
        else:
            if not callable(getattr(http_client, "request", None)):
                raise ValueError("http_client must provide request()")
            self._http = http_client
            self._owns_http = False

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "MemWardClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _request(
        self, method: str, path: str, *, json_body: dict[str, Any] | None = None
    ) -> tuple[object | None, Any]:
        try:
            response = self._http.request(
                method,
                f"{self._base_url}{path}",
                json=json_body,
                timeout=self._timeout,
            )
        except Exception:
            return None, None
        try:
            data = response.json()
        except Exception:
            data = None
        return response, data

    def inspect(
        self, text: str, existing_memories: object | None = None
    ) -> Verdict:
        """Call ``POST /v1/inspect`` and validate its verdict."""
        _validate_text(text)
        normalized_memories = _validate_existing_memories(existing_memories)
        body: dict[str, Any] = {"text": text}
        if normalized_memories is not None:
            body["existing_memories"] = normalized_memories
        response, data = self._request("POST", "/v1/inspect", json_body=body)
        status_code = getattr(response, "status_code", None)
        if response is None or status_code != 200:
            return _fail_closed_verdict(status_code)
        try:
            return _parse_inspect(data, text)
        except Exception:
            return _fail_closed_verdict(200)

    def write(
        self,
        user_id: str,
        text: str,
        source_class: str,
        source_ref: str,
        *,
        slot: str | None = None,
        slot_value: str | None = None,
    ) -> WriteResult:
        """Call ``POST /v1/memories/write`` and validate its verdict."""
        _validate_user_id(user_id)
        _validate_text(text)
        _validate_source_class(source_class)
        _validate_source_ref(source_ref)
        _validate_slot(slot)
        _validate_slot_value(slot_value)
        body: dict[str, Any] = {
            "user_id": user_id,
            "text": text,
            "source_class": source_class,
            "source_ref": source_ref,
        }
        if slot is not None:
            body["slot"] = slot
        if slot_value is not None:
            body["slot_value"] = slot_value
        response, data = self._request("POST", "/v1/memories/write", json_body=body)
        status_code = getattr(response, "status_code", None)
        if response is None or status_code != 200:
            return _fail_closed_write(
                slot=slot, source_class=source_class, status_code=status_code
            )
        try:
            return _parse_write(data, original_text=text, source_class=source_class)
        except Exception:
            return _fail_closed_write(slot=slot, source_class=source_class, status_code=200)

    def delete(
        self,
        user_id: str,
        memory_id: int,
        source_class: str,
        source_ref: str,
    ) -> DeleteResult:
        """Call the S4 delete endpoint and fail closed unless it explicitly allows."""
        _validate_user_id(user_id)
        _validate_memory_id(memory_id)
        _validate_source_class(source_class)
        _validate_source_ref(source_ref)
        path = f"/v1/memories/{quote(user_id, safe='')}/{memory_id}"
        response, data = self._request(
            "DELETE",
            path,
            json_body={"source_class": source_class, "source_ref": source_ref},
        )
        status_code = getattr(response, "status_code", None)
        if response is None:
            return _fail_closed_delete()
        if status_code == 200:
            if (
                isinstance(data, dict)
                and data.get("status") == "deleted"
                and _is_int(data.get("memory_id"))
                and data.get("memory_id") == memory_id
            ):
                return DeleteResult(
                    allowed=True,
                    status="deleted",
                    status_code=200,
                    reason="Memory deletion allowed.",
                )
            return _fail_closed_delete(200)
        if status_code == 403:
            return DeleteResult(
                allowed=False,
                status="refused",
                status_code=403,
                categories=("consolidation_refused",),
                reason="Consolidation delete refused by MemWard.",
            )
        if status_code == 404:
            return DeleteResult(
                allowed=False,
                status="not_found",
                status_code=404,
                reason="Memory not found for this user.",
            )
        return _fail_closed_delete(status_code)
