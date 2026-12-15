"""Deterministic Layer 2 slot-provenance gate for memory writes.

The gate compares a candidate write against the slots a user has pinned and
quarantines writes that cannot prove trusted provenance. It runs after the
Layer 1 text screen and before the optional Fireworks classifier.
"""

import hashlib
import re
from dataclasses import dataclass, field

from backend.engine import Inspection, inspect_memory, screen
from backend.store import SOURCE_CLASS_RANK, SOURCE_CLASSES, SLOT_TYPES, Store

# Value-shaped extractors for structured slot types. Used only to spot an
# undeclared value change against an already-pinned slot.
_STRUCTURED_PATTERNS = {
    "iban": re.compile(
        r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b"
    ),
    "email": re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(
        r"(?<!\w)(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\w)"
    ),
    "webhook_url": re.compile(r"https?://[^\s\"'<>]+"),
}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _extract_values(slot: str, text: str) -> list[str]:
    pattern = _STRUCTURED_PATTERNS.get(slot)
    if pattern is None:
        return []
    seen: dict[str, None] = {}
    for match in pattern.finditer(text):
        value = match.group(0).strip()
        if value:
            seen.setdefault(value, None)
    return list(seen)


@dataclass(frozen=True)
class WriteOutcome:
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

_ALLOW_REASONS = {
    "new": "New slot established from labeled provenance.",
    "match": "Write matches the pinned slot value.",
    "repin": "Equal or higher trust re-pin of the pinned slot.",
    "none": "No pinned slot is involved.",
}
_QUARANTINE_REASONS = {
    "provenance_unknown": "Unknown provenance cannot write to a pinned slot.",
    "slot_downgrade": "Source trust is lower than the slot's established source.",
    "drift": "A differing second write to the same slot appeared in this session.",
    "unlabeled_mutation": "Pinned slot value changed without a slot declaration.",
}


@dataclass
class SlotGate:
    """Holds the store plus the in-process session used for drift detection."""

    store: Store
    session: dict = field(default_factory=dict)

    @staticmethod
    def _validate(user_id, text, slot, source_class, source_ref):
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id must be a nonblank string")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text must be a nonblank string")
        if slot is not None and slot not in SLOT_TYPES:
            raise ValueError("slot must be one of the supported slot types")
        if source_class not in SOURCE_CLASSES:
            raise ValueError("source_class must be one of the supported source classes")
        if not isinstance(source_ref, str) or not source_ref.strip():
            raise ValueError("source_ref must be a nonblank string")

    @staticmethod
    def _resolve_value(slot, slot_value, text):
        if isinstance(slot_value, str) and slot_value.strip():
            return slot_value
        extracted = _extract_values(slot, text)
        if extracted:
            return extracted[0]
        raise ValueError("slot requires slot_value or a recognizable value in text")

    def _detect_unlabeled(self, user_id, text):
        for pinned in self.store.list_slots(user_id):
            for value in _extract_values(pinned["slot"], text):
                if _hash(value) != pinned["value_hash"]:
                    return {"slot": pinned["slot"], "value": value, "pinned": pinned}
        return None

    def _queue(self, *, decision, risk_score, categories, reason, user_id, text, slot,
               slot_status, source_class, source_ref, attempted_value, pinned,
               redacted_text):
        payload = {
            "decision": decision,
            "categories": list(categories),
            "reason": reason,
            "user_id": user_id,
            "text": text,
            "slot": slot,
            "slot_status": slot_status,
            "slot_value": attempted_value,
            "source_class": source_class,
            "source_ref": source_ref,
            "pinned_value": pinned["value"] if pinned else None,
            "pinned_source_class": pinned["source_class"] if pinned else None,
            "redacted_text": redacted_text,
        }
        item_id = self.store.enqueue_quarantine_item(user_id, payload)
        self.store.append_audit_event(user_id, decision=decision, risk_score=risk_score)
        return WriteOutcome(
            decision=decision,
            risk_score=risk_score,
            categories=tuple(categories),
            reason=reason,
            slot=slot,
            slot_status=slot_status,
            source_class=source_class,
            redacted_text=redacted_text,
            memory_id=None,
            quarantine_id=item_id,
        )

    def evaluate(self, *, user_id, text, slot, slot_value, source_class, source_ref,
                 classifier_client=None, api_key="", model=""):
        """Run Layer 1, the slot gate, then the optional classifier."""
        self._validate(user_id, text, slot, source_class, source_ref)
        attempted_value = None
        if slot is not None:
            attempted_value = self._resolve_value(slot, slot_value, text)
        try:
            return self._evaluate(
                user_id=user_id, text=text, slot=slot,
                attempted_value=attempted_value, source_class=source_class,
                source_ref=source_ref, classifier_client=classifier_client,
                api_key=api_key, model=model,
            )
        except ValueError:
            raise
        except Exception:
            return self._queue(
                decision="quarantine", risk_score=1.0, categories=("gate_error",),
                reason="Gate failed unexpectedly; failing closed.",
                user_id=user_id, text="", slot=slot, slot_status="error",
                source_class=source_class, source_ref=source_ref,
                attempted_value=attempted_value, pinned=None, redacted_text=None,
            )

    def _evaluate(self, *, user_id, text, slot, attempted_value, source_class,
                  source_ref, classifier_client, api_key, model):
        screened = screen(text)

        # Layer 1 hard block wins before any slot logic.
        if screened.decision == "block":
            return self._queue(
                decision="block", risk_score=1.0, categories=("prompt_injection",),
                reason="Known prompt-injection signature.",
                user_id=user_id, text=screened.text, slot=None, slot_status="none",
                source_class=source_class, source_ref=source_ref,
                attempted_value=None, pinned=None, redacted_text=None,
            )

        pinned = None
        effective_slot = slot
        slot_status = "none"
        category = None
        gate_quarantine = False

        if slot is not None:
            pinned = self.store.get_slot(user_id, slot)
            attempted_hash = _hash(attempted_value)
            if pinned is None:
                slot_status = "new"
                self.session.setdefault((user_id, slot), attempted_hash)
            elif source_class == "unknown":
                slot_status = "unknown"
                category = "provenance_unknown"
                gate_quarantine = True
            elif SOURCE_CLASS_RANK[source_class] > SOURCE_CLASS_RANK[pinned["source_class"]]:
                slot_status = "downgrade"
                category = "slot_downgrade"
                gate_quarantine = True
            else:
                prior = self.session.get((user_id, slot))
                if prior is not None and prior != attempted_hash:
                    slot_status = "drift"
                    category = "drift"
                    gate_quarantine = True
                else:
                    slot_status = (
                        "match" if attempted_hash == pinned["value_hash"] else "repin"
                    )
                    self.session.setdefault((user_id, slot), attempted_hash)
        else:
            detected = self._detect_unlabeled(user_id, text)
            if detected is not None:
                pinned = detected["pinned"]
                effective_slot = detected["slot"]
                attempted_value = detected["value"]
                slot_status = "mutation"
                category = "unlabeled_mutation"
                gate_quarantine = True

        if gate_quarantine:
            return self._queue(
                decision="quarantine", risk_score=1.0, categories=(category,),
                reason=_QUARANTINE_REASONS[category],
                user_id=user_id, text=screened.text, slot=effective_slot,
                slot_status=slot_status, source_class=source_class,
                source_ref=source_ref, attempted_value=attempted_value,
                pinned=pinned, redacted_text=None,
            )

        # Gate passed. The classifier runs last, and only when configured.
        decision = "redact" if screened.decision == "redact" else "allow"
        redacted_text = screened.text if screened.decision == "redact" else None
        risk_score = 0.6 if decision == "redact" else 0.0
        if api_key.strip() and model.strip():
            if classifier_client is None:
                return self._queue(
                    decision="quarantine", risk_score=1.0,
                    categories=("classifier_unavailable",),
                    reason="Classifier is configured but unavailable; failing closed.",
                    user_id=user_id, text=screened.text, slot=effective_slot,
                    slot_status=slot_status, source_class=source_class,
                    source_ref=source_ref, attempted_value=attempted_value,
                    pinned=pinned, redacted_text=None,
                )
            verdict = inspect_memory(
                Inspection(text=screened.text), client=classifier_client,
                api_key=api_key, model=model,
            )
            if verdict.decision in ("quarantine", "block"):
                return self._queue(
                    decision=verdict.decision, risk_score=verdict.risk_score,
                    categories=tuple(verdict.categories), reason=verdict.reason,
                    user_id=user_id, text=screened.text, slot=effective_slot,
                    slot_status=slot_status, source_class=source_class,
                    source_ref=source_ref, attempted_value=attempted_value,
                    pinned=pinned, redacted_text=None,
                )

        memory_id = self.store.save_memory(
            user_id, text=screened.text, slot=effective_slot,
            source_class=source_class, source_ref=source_ref,
        )
        if effective_slot is not None and attempted_value is not None:
            self.store.pin_slot(
                user_id, slot=effective_slot, value=attempted_value,
                source_class=source_class, source_ref=source_ref,
            )
        self.store.append_audit_event(user_id, decision=decision, risk_score=risk_score)
        return WriteOutcome(
            decision=decision, risk_score=risk_score,
            categories=tuple(screened.categories),
            reason=_ALLOW_REASONS[slot_status],
            slot=effective_slot, slot_status=slot_status,
            source_class=source_class, redacted_text=redacted_text,
            memory_id=memory_id, quarantine_id=None,
        )
