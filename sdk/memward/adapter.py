"""Generic memory-store adapter and thin Mem0-compatible shim."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from .client import (
    DECISIONS,
    FAIL_CLOSED_CATEGORY,
    SLOT_TYPES,
    DeleteResult,
    _is_int,
    _is_number,
    _validate_memory_id,
    _validate_slot,
    _validate_slot_value,
    _validate_source_class,
    _validate_source_ref,
    _validate_text,
    _validate_user_id,
)


@dataclass(frozen=True)
class AdapterResult:
    """Outcome of an adapter write, including whether upstream was called."""

    decision: str
    risk_score: float
    categories: tuple[str, ...]
    reason: str
    forwarded: bool
    forwarded_text: str | None
    slot: str | None
    slot_status: str
    source_class: str
    redacted_text: str | None = None
    memory_id: int | None = None
    quarantine_id: int | None = None
    upstream_result: object | None = None
    fail_closed: bool = False


def _field(result: object, name: str, default: object = None) -> object:
    if isinstance(result, Mapping):
        return result.get(name, default)
    return getattr(result, name, default)


def _validate_upstream_id(value: object) -> object:
    if isinstance(value, str):
        if not value.strip():
            raise ValueError("upstream memory_id must be a nonblank string")
        return value
    if _is_int(value):
        if value <= 0:
            raise ValueError("upstream memory_id must be positive")
        return value
    raise ValueError("upstream memory_id must be a string or positive integer")


def _extract_upstream_ids(result: object) -> list[object]:
    found: list[object] = []
    seen: set[object] = set()

    def add(value: object) -> None:
        if (isinstance(value, str) and value.strip()) or (
            _is_int(value) and value > 0
        ):
            if value not in seen:
                seen.add(value)
                found.append(value)

    if isinstance(result, Mapping):
        nested = result.get("results")
        if isinstance(nested, list):
            for item in nested:
                if isinstance(item, Mapping):
                    if "id" in item:
                        add(item.get("id"))
                    elif "memory_id" in item:
                        add(item.get("memory_id"))
        if "id" in result:
            add(result.get("id"))
        if "memory_id" in result:
            add(result.get("memory_id"))
    else:
        add(result)
    return found


class MemoryStoreAdapter:
    """Gate generic memory-store writes/deletes through MemWard.

    ``store`` must provide ``add(text, *, user_id, metadata=None)`` and,
    for delete guarding, ``delete(memory_id, *, user_id)``. Explicit callables
    may be supplied instead. Only allow/redact verdicts reach the upstream
    store; redact forwards ``redacted_text``, never the original text.
    """

    def __init__(
        self,
        client: object,
        store: object | None = None,
        *,
        add: object | None = None,
        delete: object | None = None,
        default_user_id: str | None = None,
        default_source_class: str = "unknown",
        default_source_ref: str = "memward-sdk",
    ) -> None:
        if client is None:
            raise ValueError("client is required")
        if add is None:
            add = getattr(store, "add", None)
        if not callable(add):
            raise ValueError("store with add() or an add callable is required")
        if delete is None and store is not None:
            delete = getattr(store, "delete", None)
        if delete is not None and not callable(delete):
            raise ValueError("delete must be callable")
        self._client = client
        self._add = add
        self._delete = delete
        self._default_user_id = (
            None if default_user_id is None else _validate_user_id(default_user_id)
        )
        _validate_source_class(default_source_class)
        self._default_source_class = default_source_class
        self._default_source_ref = _validate_source_ref(default_source_ref)

    def resolve_context(
        self,
        *,
        user_id: str | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
    ) -> tuple[str, str, str]:
        resolved_user = self._default_user_id if user_id is None else user_id
        resolved_class = (
            self._default_source_class if source_class is None else source_class
        )
        resolved_ref = self._default_source_ref if source_ref is None else source_ref
        return (
            _validate_user_id(resolved_user),
            _validate_source_class(resolved_class),
            _validate_source_ref(resolved_ref),
        )

    @staticmethod
    def _fail_closed(*, slot: str | None, source_class: str) -> AdapterResult:
        return AdapterResult(
            decision="quarantine",
            risk_score=1.0,
            categories=(FAIL_CLOSED_CATEGORY,),
            reason=(
                "MemWard gate failed or returned an invalid verdict; "
                "write was not forwarded."
            ),
            forwarded=False,
            forwarded_text=None,
            slot=slot if slot in SLOT_TYPES else None,
            slot_status="error",
            source_class=source_class,
            redacted_text=None,
            memory_id=None,
            quarantine_id=None,
            upstream_result=None,
            fail_closed=True,
        )

    def _normalize_write(
        self,
        raw: object,
        *,
        text: str,
        requested_slot: str | None,
        source_class: str,
    ) -> tuple[AdapterResult, str | None]:
        if raw is None:
            raise ValueError("missing write result")
        decision = _field(raw, "decision")
        if decision not in DECISIONS:
            raise ValueError("unknown decision")
        risk_score = _field(raw, "risk_score", None)
        if risk_score is None:
            risk_score = 0.0 if decision == "allow" else (
                0.6 if decision == "redact" else 1.0
            )
        if not _is_number(risk_score) or not 0 <= risk_score <= 1:
            raise ValueError("invalid risk_score")
        categories = _field(raw, "categories", ())
        if not isinstance(categories, (list, tuple)) or not all(
            isinstance(category, str) for category in categories
        ):
            raise ValueError("invalid categories")
        reason = _field(raw, "reason", "")
        if not isinstance(reason, str):
            raise ValueError("invalid reason")
        redacted_text = _field(raw, "redacted_text", None)
        if redacted_text is not None and not isinstance(redacted_text, str):
            raise ValueError("invalid redacted_text")
        memory_id = _field(raw, "memory_id", None)
        if memory_id is not None and (not _is_int(memory_id) or memory_id <= 0):
            raise ValueError("invalid memory_id")
        quarantine_id = _field(raw, "quarantine_id", None)
        if quarantine_id is not None and (
            not _is_int(quarantine_id) or quarantine_id <= 0
        ):
            raise ValueError("invalid quarantine_id")
        slot = _field(raw, "slot", requested_slot)
        if slot is not None and (not isinstance(slot, str) or slot not in SLOT_TYPES):
            raise ValueError("invalid slot")
        slot_status = _field(raw, "slot_status", "error")
        if not isinstance(slot_status, str) or not slot_status.strip():
            raise ValueError("invalid slot_status")
        response_source = _field(raw, "source_class", source_class)
        if response_source != source_class:
            raise ValueError("source_class mismatch")
        fail_closed = _field(raw, "fail_closed", False)
        if not isinstance(fail_closed, bool) or fail_closed:
            raise ValueError("fail-closed or invalid fail_closed flag")

        if decision == "allow":
            if memory_id is None or quarantine_id is not None or redacted_text is not None:
                raise ValueError("malformed allow verdict")
            content: str | None = text
        elif decision == "redact":
            if (
                memory_id is None
                or quarantine_id is not None
                or not isinstance(redacted_text, str)
                or not redacted_text
                or redacted_text == text
            ):
                raise ValueError("malformed redact verdict")
            content = redacted_text
        else:
            if memory_id is not None or redacted_text is not None:
                raise ValueError("malformed refused verdict")
            content = None

        result = AdapterResult(
            decision=decision,
            risk_score=float(risk_score),
            categories=tuple(categories),
            reason=reason,
            forwarded=False,
            forwarded_text=None,
            slot=slot,
            slot_status=slot_status,
            source_class=source_class,
            redacted_text=redacted_text,
            memory_id=memory_id,
            quarantine_id=quarantine_id,
            upstream_result=None,
            fail_closed=fail_closed,
        )
        return result, content

    def gate_write(
        self,
        text: str,
        *,
        user_id: str | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
        slot: str | None = None,
        slot_value: str | None = None,
    ) -> tuple[AdapterResult, str | None]:
        """Run MemWard's gated write and return the validated result and content.

        ``content`` is the original text for allow, the redacted text for
        redact, and ``None`` for quarantine, block, or fail-closed outcomes.
        """
        _validate_text(text)
        resolved_user, resolved_class, resolved_ref = self.resolve_context(
            user_id=user_id, source_class=source_class, source_ref=source_ref
        )
        _validate_slot(slot)
        _validate_slot_value(slot_value)
        try:
            raw = self._client.write(
                resolved_user,
                text,
                resolved_class,
                resolved_ref,
                slot=slot,
                slot_value=slot_value,
            )
        except Exception:
            return self._fail_closed(slot=slot, source_class=resolved_class), None
        try:
            return self._normalize_write(
                raw,
                text=text,
                requested_slot=slot,
                source_class=resolved_class,
            )
        except Exception:
            return self._fail_closed(slot=slot, source_class=resolved_class), None

    def _call_add(
        self, content: str, *, user_id: str, metadata: object | None
    ) -> object:
        kwargs: dict[str, object] = {"user_id": user_id}
        if metadata is not None:
            kwargs["metadata"] = metadata
        return self._add(content, **kwargs)

    def add(
        self,
        text: str,
        *,
        user_id: str | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
        slot: str | None = None,
        slot_value: str | None = None,
        metadata: object | None = None,
    ) -> AdapterResult:
        """Gate a text write, forwarding only allow/redact to the upstream store."""
        _validate_text(text)
        resolved_user, resolved_class, resolved_ref = self.resolve_context(
            user_id=user_id, source_class=source_class, source_ref=source_ref
        )
        result, content = self.gate_write(
            text,
            user_id=resolved_user,
            source_class=resolved_class,
            source_ref=resolved_ref,
            slot=slot,
            slot_value=slot_value,
        )
        if content is None:
            return result
        upstream = self._call_add(
            content, user_id=resolved_user, metadata=metadata
        )
        return replace(result, forwarded=True, forwarded_text=content, upstream_result=upstream)

    def delete(
        self,
        memory_id: int,
        *,
        user_id: str | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
        upstream_memory_id: object | None = None,
    ) -> DeleteResult:
        """Guard an upstream delete through the S4 API before forwarding it.

        ``memory_id`` is MemWard's integer memory ID. ``upstream_memory_id``
        defaults to it when the upstream store uses the same ID.
        """
        _validate_memory_id(memory_id)
        resolved_user, resolved_class, resolved_ref = self.resolve_context(
            user_id=user_id, source_class=source_class, source_ref=source_ref
        )
        if self._delete is None:
            raise ValueError("upstream delete is not configured")
        if upstream_memory_id is None:
            upstream_memory_id = memory_id
        _validate_upstream_id(upstream_memory_id)
        try:
            raw = self._client.delete(
                resolved_user, memory_id, resolved_class, resolved_ref
            )
        except Exception:
            return DeleteResult(
                allowed=False,
                status="failed",
                categories=(FAIL_CLOSED_CATEGORY,),
                reason="MemWard delete guard failed; delete was not forwarded.",
            )
        try:
            if raw is None:
                raise ValueError("missing delete result")
            allowed = _field(raw, "allowed", None)
            status = _field(raw, "status", None)
            status_code = _field(raw, "status_code", None)
            categories = _field(raw, "categories", ())
            reason = _field(raw, "reason", "")
            if type(allowed) is not bool:
                raise ValueError("invalid allowed flag")
            if not isinstance(status, str) or not status:
                raise ValueError("invalid status")
            if status_code is not None and not _is_int(status_code):
                raise ValueError("invalid status_code")
            if not isinstance(categories, (list, tuple)) or not all(
                isinstance(category, str) for category in categories
            ):
                raise ValueError("invalid categories")
            if not isinstance(reason, str):
                raise ValueError("invalid reason")
        except Exception:
            return DeleteResult(
                allowed=False,
                status="failed",
                categories=(FAIL_CLOSED_CATEGORY,),
                reason="MemWard delete guard returned an invalid result; failing closed.",
            )
        if not allowed:
            return DeleteResult(
                allowed=False,
                status=status,
                status_code=status_code,
                categories=tuple(categories),
                reason=reason,
            )
        if status != "deleted":
            return DeleteResult(
                allowed=False,
                status="failed",
                status_code=status_code,
                categories=(FAIL_CLOSED_CATEGORY,),
                reason="MemWard delete guard did not confirm deletion; failing closed.",
            )
        upstream = self._delete(upstream_memory_id, user_id=resolved_user)
        return DeleteResult(
            allowed=True,
            status="deleted",
            status_code=status_code,
            categories=tuple(categories),
            reason=reason or "Memory deletion allowed.",
            upstream_result=upstream,
        )


def _messages_to_text(messages: object) -> str:
    if isinstance(messages, str):
        return _validate_text(messages)
    if isinstance(messages, Mapping):
        messages = [messages]
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError("messages must be a nonblank string or non-empty text list")
    parts = []
    for item in messages:
        if isinstance(item, str):
            parts.append(_validate_text(item, "message content"))
        elif isinstance(item, Mapping):
            content = item.get("content")
            if not isinstance(content, str):
                raise ValueError("only text message content is supported")
            parts.append(_validate_text(content, "message content"))
        else:
            raise ValueError("only text message content is supported")
    joined = "\n".join(parts)
    if len(joined) > 8192:
        raise ValueError("message text is too long")
    return joined


class Mem0Shim:
    """Thin Mem0-compatible add/delete shim; no mem0 dependency or deep adapter.

    ``memory`` must expose Mem0-style ``add(messages, *, user_id, metadata=...)``
    and ``delete(memory_id)`` methods. Message input is reduced to text, gated
    by MemWard, and forwarded as a single text string. Only ``add`` and
    ``delete`` are implemented.
    """

    def __init__(
        self,
        memory: object,
        client: object,
        *,
        user_id: str | None = None,
        source_class: str = "unknown",
        source_ref: str = "mem0-shim",
    ) -> None:
        if memory is None:
            raise ValueError("memory is required")
        if not callable(getattr(memory, "add", None)) or not callable(
            getattr(memory, "delete", None)
        ):
            raise ValueError("memory must provide add() and delete()")
        self._memory = memory
        self._client = client
        self._adapter = MemoryStoreAdapter(
            client,
            add=self._upstream_add,
            delete=self._upstream_delete,
            default_user_id=user_id,
            default_source_class=source_class,
            default_source_ref=source_ref,
        )
        # Mem0 deletes by ID alone, so a conflicting binding must invalidate
        # that target for every user. None marks an ambiguous upstream ID.
        self._delete_bindings: dict[str, tuple[str, object, int] | None] = {}

    def _upstream_add(
        self, content: str, *, user_id: str, metadata: object | None = None
    ) -> object:
        kwargs: dict[str, object] = {}
        if metadata is not None:
            kwargs["metadata"] = metadata
        return self._memory.add(content, user_id=user_id, **kwargs)

    def _upstream_delete(self, memory_id: object, *, user_id: str) -> object:
        del user_id
        return self._memory.delete(memory_id)

    def add(
        self,
        messages: object,
        *,
        user_id: str | None = None,
        metadata: object | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
        slot: str | None = None,
        slot_value: str | None = None,
        **kwargs: object,
    ) -> AdapterResult:
        """Gate Mem0-style messages, forwarding only allowed/redacted text."""
        text = _messages_to_text(messages)
        resolved_user, resolved_class, resolved_ref = self._adapter.resolve_context(
            user_id=user_id, source_class=source_class, source_ref=source_ref
        )
        result, content = self._adapter.gate_write(
            text,
            user_id=resolved_user,
            source_class=resolved_class,
            source_ref=resolved_ref,
            slot=slot,
            slot_value=slot_value,
        )
        if content is None:
            return result
        upstream_kwargs = dict(kwargs)
        if metadata is not None:
            upstream_kwargs["metadata"] = metadata
        upstream = self._memory.add(
            content, user_id=resolved_user, **upstream_kwargs
        )
        if result.memory_id is not None:
            for upstream_id in _extract_upstream_ids(upstream):
                key = str(upstream_id)
                binding = (resolved_user, upstream_id, result.memory_id)
                previous = self._delete_bindings.setdefault(key, binding)
                if previous != binding:
                    self._delete_bindings[key] = None
        return replace(
            result,
            forwarded=True,
            forwarded_text=content,
            upstream_result=upstream,
        )

    def delete(
        self,
        memory_id: object,
        *,
        user_id: str | None = None,
        source_class: str | None = None,
        source_ref: str | None = None,
        memward_memory_id: int | None = None,
    ) -> DeleteResult:
        """Guard a Mem0 delete through S4 before calling upstream ``delete``."""
        _validate_upstream_id(memory_id)
        resolved_user, resolved_class, resolved_ref = self._adapter.resolve_context(
            user_id=user_id, source_class=source_class, source_ref=source_ref
        )
        if memward_memory_id is not None:
            _validate_memory_id(memward_memory_id)
        key = str(memory_id)
        binding = self._delete_bindings.get(key)
        if binding is None or binding[:2] != (resolved_user, memory_id):
            return DeleteResult(
                allowed=False,
                status="refused",
                categories=("unmapped_memory",),
                reason="No unambiguous MemWard binding for this user and upstream memory.",
            )
        _, upstream_id, mapped_id = binding
        if memward_memory_id is not None and memward_memory_id != mapped_id:
            return DeleteResult(
                allowed=False,
                status="refused",
                categories=("memory_id_mismatch",),
                reason="Explicit MemWard memory ID does not match the upstream binding.",
            )
        result = self._adapter.delete(
            mapped_id,
            user_id=resolved_user,
            source_class=resolved_class,
            source_ref=resolved_ref,
            upstream_memory_id=upstream_id,
        )
        if result.allowed:
            self._delete_bindings.pop(key, None)
        return result
