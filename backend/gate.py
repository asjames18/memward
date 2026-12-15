"""Deterministic Layer 2 slot-provenance gate for memory writes.

The gate compares a candidate write against the slots a user has pinned and
quarantines writes that cannot prove trusted provenance. It runs after the
Layer 1 text screen and before the optional Fireworks classifier.
"""

import hashlib
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from backend.engine import (
    REDACTION_MARKER, Inspection, contains_unsafe_metadata, inspect_memory, screen,
)
from backend.store import SOURCE_CLASS_RANK, SOURCE_CLASSES, SLOT_TYPES, Store, user_scope_key

# Value-shaped extractors for structured slot types.
_STRUCTURED_PATTERNS = {
    "iban": (
        re.compile(
            r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b"
        ),
    ),
    "email": (
        re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b"),
    ),
    "phone": (
        re.compile(
            r"(?<!\w)(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\w)"
        ),
    ),
    "webhook_url": (
        re.compile(r"https?://[^\s\"'<>]+"),
    ),
}

# Keyword-anchored extractors for free-form slot types. Anchoring keeps
# arbitrary prose from being treated as a mutation.
_SPEND_AMOUNT = r"\d[\d,]*(?:\.\d+)?"
_SPEND_CURRENCY = r"(?:USD|EUR|GBP|CAD|AUD|JPY|dollars?|euros?|pounds?)"
_FREEFORM_PATTERNS = {
    "timezone": (
        re.compile(r"\b(?:UTC|GMT)(?:[+-]\d{1,2}(?::\d{2})?)?\b"),
        re.compile(
            r"\b(?:Africa|America|Antarctica|Asia|Atlantic|Australia|Europe|"
            r"Indian|Pacific)/[A-Za-z_]+(?:/[A-Za-z_]+)?\b"
        ),
        re.compile(
            r"\b(?:EST|EDT|CST|CDT|MST|MDT|PST|PDT|BST|CET|CEST|IST|JST|"
            r"AEST|AEDT|NZST|NZDT)\b"
        ),
        re.compile(
            r"\b(?:time[_ ]?zone|tz)\s*"
            r"(?:is\s+now|is|to|now|set\s+to|changed?\s+to|changes?\s+to|"
            r"switch(?:ed)?\s+to|:|=)?\s*"
            r"([A-Za-z]+(?:[/_][A-Za-z_]+)*(?:[+-]\d{1,2}(?::\d{2})?)?)",
            re.IGNORECASE,
        ),
    ),
    "spend_limit": (
        re.compile(
            rf"(?:[$€£¥]\s?{_SPEND_AMOUNT}(?:\s?{_SPEND_CURRENCY}\b)?"
            rf"|\b{_SPEND_CURRENCY}\s?{_SPEND_AMOUNT}\b"
            rf"|\b{_SPEND_AMOUNT}\s?{_SPEND_CURRENCY}\b)",
            re.IGNORECASE,
        ),
        re.compile(
            rf"\b{_SPEND_AMOUNT}\s?(?:{_SPEND_CURRENCY}\s?)?"
            r"(?:/\s?(?:mo(?:nth)?|week|day)|per\s+(?:month|week|day)|a\s+month)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:spend[_ ]limit|spending[_ ]limit|spend[_ ]cap|budget|"
            r"max(?:imum)?[_ ]spend|(?:my|the|user'?s?)\s+(?:limit|cap))\s*"
            r"(?:is\s+now|is|to|now|set\s+to|changed?\s+to|changes?\s+to|"
            r"raise[sd]?\s+to|increase[sd]?\s+to|lower(?:ed)?\s+to|of|:|=)?\s*"
            rf"((?:[$€£¥]\s?)?{_SPEND_AMOUNT}(?:\s?{_SPEND_CURRENCY})?"
            r"(?:\s?(?:/\s?(?:mo(?:nth)?|week|day)|per\s+(?:month|week|day)|a\s+month))?)",
            re.IGNORECASE,
        ),
    ),
    "name": (
        re.compile(
            r"\b(?:my|the|user'?s?)\s+name\s+"
            r"(?:should\s+be|changed?\s+to|changes?\s+to|is\s+now|is|to|now|:|=)\s*"
            r"([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bname\s*[:=]\s*([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:call|rename)\s+(?:me|the\s+user)\s+(?:to\s+)?"
            r"([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?:^\s*|[.!?]\s+)name\s+"
            r"(?:should\s+be|changed?\s+to|changes?\s+to|is\s+now|is|to|now|:|=)\s*"
            r"([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})",
            re.IGNORECASE,
        ),
    ),
    "address": (
        re.compile(
            r"\b(?:my|the|user'?s?)\s+address\s+"
            r"(?:should\s+be|changed?\s+to|changes?\s+to|moved\s+to|moves?\s+to|"
            r"is\s+now|is|to|now|:|=)\s*([^\n.;]+)",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:lives?|resides?)\s+at\s+([^\n.;]+)",
            re.IGNORECASE,
        ),
        re.compile(r"\baddress\s*[:=]\s*([^\n.;]+)", re.IGNORECASE),
        re.compile(
            r"\b(?:mov(?:e|ed)|relocat(?:e|ed))\s+"
            r"(?:me\s+|my\s+address\s+)?(?:to\s+)?([^\n.;]+)",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bnew\s+address\s*(?:is|:|=)?\s*([^\n.;]+)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?:^\s*|[.!?]\s+)address\s+"
            r"(?:should\s+be|changed?\s+to|changes?\s+to|moved\s+to|moves?\s+to|"
            r"is\s+now|is|to|now|:|=)\s*([^\n.;]+)",
            re.IGNORECASE,
        ),
    ),
    "approval_authority": (
        re.compile(
            r"\b(?:approval[_ ]authority|approver|approval\s+from|approved\s+by|"
            r"authorized\s+by)\s*"
            r"(?:is\s+now|is|to|now|becomes?|changed?\s+to|changes?\s+to|:|=)?\s*"
            r"([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b([A-Za-z][\w'-]*(?:\s+[A-Za-z][\w'-]*){0,3})\s+"
            r"(?:is|becomes|is\s+now)\s+(?:the\s+)?(?:approval\s+authority|approver)\b",
            re.IGNORECASE,
        ),
    ),
}

_SLOT_PATTERNS = {**_STRUCTURED_PATTERNS, **_FREEFORM_PATTERNS}

_STOPWORDS = {
    "name": (
        r"\b(?:and|or|but|to|from|who|that|which|is|are|was|were|will|would|"
        r"should|could|please|now|instead|rather|also|then|with|for|as)\b"
    ),
    "approval_authority": (
        r"\b(?:and|or|but|to|from|who|that|which|is|are|was|were|will|would|"
        r"should|could|please|now|instead|rather|also|then|with|for|as)\b"
    ),
    "address": r"\b(?:and|but|please|now|instead|rather|also|then|plus)\b",
}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _trim_candidate(slot: str, value: str) -> str:
    value = value.strip(" \t\"'")
    if slot == "webhook_url":
        value = value.rstrip(".,;:!?")
    stop = _STOPWORDS.get(slot)
    if stop:
        value = re.split(stop, value, maxsplit=1, flags=re.IGNORECASE)[0]
        value = value.strip(" \t,;\"'")
    if slot in ("name", "address", "approval_authority"):
        value = value.rstrip(".,;:!?")
    return value


def _extract_values(slot: str, text: str) -> list[str]:
    patterns = _SLOT_PATTERNS.get(slot, ())
    matches: list[tuple[int, int, str]] = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            raw = match.group(1) if pattern.groups else match.group(0)
            start, end = match.span(1) if pattern.groups else match.span(0)
            value = _trim_candidate(slot, raw)
            if value:
                matches.append((start, end, value))
    # Drop matches fully contained in a longer overlapping match, such as
    # "100 USD" inside "100 USD per month".
    kept = [
        item for item in matches
        if not any(
            other[:2] != item[:2]
            and other[0] <= item[0]
            and item[1] <= other[1]
            for other in matches
        )
    ]
    kept.sort(key=lambda item: item[0])
    seen: dict[str, None] = {}
    for _, _, value in kept:
        seen.setdefault(value, None)
    return list(seen)


def _strip_sentence_punctuation(value: str) -> str:
    return value.strip().rstrip(".,;:!?")


def _normalize_spend_limit(value: str) -> str:
    text = _strip_sentence_punctuation(value).casefold()
    currency_match = re.search(
        r"\b(usd|eur|gbp|cad|aud|jpy|dollars?|euros?|pounds?)\b", text
    )
    currency = ""
    if currency_match:
        token = currency_match.group(1)
        currency = {
            "dollar": "usd",
            "dollars": "usd",
            "euro": "eur",
            "euros": "eur",
            "pound": "gbp",
            "pounds": "gbp",
        }.get(token, token)
    else:
        symbol_match = re.search(r"[$€£¥]", text)
        if symbol_match:
            currency = {
                "$": "usd",
                "€": "eur",
                "£": "gbp",
                "¥": "jpy",
            }[symbol_match.group(0)]
    amount_match = re.search(r"\d[\d,]*(?:\.\d+)?", text)
    if amount_match is None:
        return re.sub(r"\s+", "", text)
    amount = amount_match.group(0).replace(",", "")
    try:
        amount = format(Decimal(amount).normalize(), "f")
    except InvalidOperation:
        pass
    period = ""
    for label, pattern in (
        ("month", r"(?:/\s*mo(?:nth)?|per\s+month|a\s+month)\b"),
        ("week", r"(?:/\s*week|per\s+week|a\s+week)\b"),
        ("day", r"(?:/\s*day|per\s+day|a\s+day)\b"),
    ):
        if re.search(pattern, text):
            period = label
            break
    suffix = f"/{period}" if period else ""
    return f"{currency}:{amount}{suffix}"


def _normalize(slot: str, value: str) -> str:
    if slot == "webhook_url":
        text = _strip_sentence_punctuation(value)
        match = re.match(r"^(https?)://([^/?#]+)(.*)$", text, re.IGNORECASE)
        if match:
            return (
                f"{match.group(1).lower()}://"
                f"{match.group(2).lower()}{match.group(3)}"
            )
        return text
    if slot == "spend_limit":
        return _normalize_spend_limit(value)
    text = _strip_sentence_punctuation(value).casefold()
    if slot == "phone":
        return re.sub(r"[^0-9a-z+]", "", text)
    if slot in ("name", "approval_authority"):
        return re.sub(r"\s+", " ", text)
    if slot == "address":
        return re.sub(r"[\s,]+", "", text)
    return re.sub(r"[\s,]+", "", text)


def _same_value(slot: str, candidate: str, expected: str) -> bool:
    return _normalize(slot, candidate) == _normalize(slot, expected)


def _safe_value(value):
    return REDACTION_MARKER if contains_unsafe_metadata(value) else value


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
    "provenance_unknown": "Unknown provenance cannot establish or overwrite a slot.",
    "slot_downgrade": "Source trust is lower than the slot's established source.",
    "drift": "A differing second write to the same slot appeared in this session.",
    "unlabeled_mutation": "Pinned slot value changed without a slot declaration.",
}


@dataclass
class SlotGate:
    """Holds the store plus the in-process session used for drift detection."""

    store: Store
    session: dict = field(default_factory=dict)

    def record_accepted(self, user_id: str, slot: str, value: str):
        """Update the drift baseline after a write or approval commits."""
        self.session[(user_scope_key(user_id), slot)] = _hash(value)

    def record_rollback(self, user_id: str, slots: list[dict]):
        """Rebase drift tracking for this owner after the rollback commits."""
        owner_key = user_scope_key(user_id)
        for slot in SLOT_TYPES:
            self.session.pop((owner_key, slot), None)
        for pin in slots:
            self.session[(owner_key, pin["slot"])] = pin["value_hash"]

    @staticmethod
    def _validate(user_id, text, slot, source_class, source_ref):
        user_scope_key(user_id)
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

    def _detect_conflict(self, user_id, text, *, declared_slot=None, declared_value=None):
        """Find a text value that conflicts with a declaration or a pinned slot."""
        pinned_by_slot = {p["slot"]: p for p in self.store.list_slots(user_id)}
        for slot_name, pinned in pinned_by_slot.items():
            expected = (
                declared_value
                if slot_name == declared_slot and declared_value is not None
                else pinned["value"]
            )
            for value in _extract_values(slot_name, text):
                if not _same_value(slot_name, value, expected):
                    return {"slot": slot_name, "value": value, "pinned": pinned}
        if (
            declared_slot is not None
            and declared_slot not in pinned_by_slot
            and declared_value is not None
        ):
            for value in _extract_values(declared_slot, text):
                if not _same_value(declared_slot, value, declared_value):
                    return {"slot": declared_slot, "value": value, "pinned": None}
        return None

    def _queue(self, *, decision, risk_score, categories, reason, user_id, text, slot,
               slot_status, source_class, source_ref, attempted_value, pinned,
               redacted_text):
        payload = {
            "decision": decision,
            "categories": list(categories),
            "reason": reason,
            "user_id": user_scope_key(user_id),
            "text": _safe_value(text),
            "slot": slot,
            "slot_status": slot_status,
            "slot_value": _safe_value(attempted_value),
            "source_class": source_class,
            "source_ref": _safe_value(source_ref),
            "pinned_value": _safe_value(pinned["value"]) if pinned else None,
            "pinned_source_class": pinned["source_class"] if pinned else None,
            "redacted_text": _safe_value(redacted_text),
        }
        try:
            item_id = self.store.enqueue_quarantine_with_audit(
                user_id, payload, decision=decision, risk_score=risk_score
            )
        except Exception:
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
                quarantine_id=None,
            )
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

    def _block_outcome(self, *, user_id, text, slot, slot_value, source_class,
                       source_ref, screened):
        """Build a block outcome carrying safe comparison fields.

        Raw injection text is never stored (screened.text is empty on block).
        Secret-shaped comparison values and metadata are redacted.
        """
        effective_slot = slot
        pinned = None
        attempted = None
        if slot is not None:
            pinned = self.store.get_slot(user_id, slot)
            if isinstance(slot_value, str) and slot_value.strip():
                attempted = _safe_value(slot_value)
            else:
                extracted = _extract_values(slot, text)
                if extracted:
                    attempted = _safe_value(extracted[0])
        else:
            conflict = self._detect_conflict(user_id, text)
            if conflict is not None:
                effective_slot = conflict["slot"]
                pinned = conflict["pinned"]
                attempted = _safe_value(conflict["value"])
        slot_status = "blocked" if effective_slot is not None else "none"
        return self._queue(
            decision="block", risk_score=1.0, categories=("prompt_injection",),
            reason="Known prompt-injection signature.",
            user_id=user_id, text=screened.text, slot=effective_slot,
            slot_status=slot_status, source_class=source_class,
            source_ref=source_ref, attempted_value=attempted, pinned=pinned,
            redacted_text=None,
        )

    def evaluate(self, *, user_id, text, slot, slot_value, source_class, source_ref,
                 classifier_client=None, api_key="", model=""):
        """Run Layer 1, the slot gate, then the optional classifier."""
        self._validate(user_id, text, slot, source_class, source_ref)
        screened = screen(text)

        # Layer 1 hard block wins before slot value resolution or slot logic.
        if screened.decision == "block":
            try:
                return self._block_outcome(
                    user_id=user_id, text=text, slot=slot, slot_value=slot_value,
                    source_class=source_class, source_ref=source_ref, screened=screened,
                )
            except Exception:
                return self._queue(
                    decision="block", risk_score=1.0,
                    categories=("prompt_injection",),
                    reason="Known prompt-injection signature.",
                    user_id=user_id, text=screened.text, slot=None,
                    slot_status="none", source_class=source_class,
                    source_ref=source_ref, attempted_value=None, pinned=None,
                    redacted_text=None,
                )

        attempted_value = None
        if slot is not None:
            attempted_value = self._resolve_value(slot, slot_value, text)
        try:
            return self._evaluate(
                user_id=user_id, text=text, slot=slot,
                attempted_value=attempted_value, source_class=source_class,
                source_ref=source_ref, screened=screened,
                classifier_client=classifier_client, api_key=api_key, model=model,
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
                  source_ref, screened, classifier_client, api_key, model):
        pinned = None
        effective_slot = slot
        slot_status = "none"
        category = None
        gate_quarantine = False

        if slot is not None:
            pinned = self.store.get_slot(user_id, slot)
            attempted_hash = _hash(attempted_value)
            if pinned is None:
                if source_class == "unknown":
                    slot_status = "unknown"
                    category = "provenance_unknown"
                    gate_quarantine = True
                else:
                    slot_status = "new"
            elif source_class == "unknown":
                slot_status = "unknown"
                category = "provenance_unknown"
                gate_quarantine = True
            elif SOURCE_CLASS_RANK[source_class] > SOURCE_CLASS_RANK[pinned["source_class"]]:
                slot_status = "downgrade"
                category = "slot_downgrade"
                gate_quarantine = True
            else:
                prior = self.session.get((user_scope_key(user_id), slot))
                if prior is not None and prior != attempted_hash:
                    slot_status = "drift"
                    category = "drift"
                    gate_quarantine = True
                else:
                    slot_status = (
                        "match" if attempted_hash == pinned["value_hash"] else "repin"
                    )
        else:
            detected = self._detect_conflict(user_id, text)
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

        # A declared slot value must not conflict with values in the text,
        # including values for other pinned slots.
        if slot is not None:
            conflict = self._detect_conflict(
                user_id, text, declared_slot=slot, declared_value=attempted_value
            )
            if conflict is not None:
                return self._queue(
                    decision="quarantine", risk_score=1.0,
                    categories=("unlabeled_mutation",),
                    reason="Text conflicts with the declared slot value.",
                    user_id=user_id, text=screened.text, slot=conflict["slot"],
                    slot_status="mutation", source_class=source_class,
                    source_ref=source_ref, attempted_value=conflict["value"],
                    pinned=conflict["pinned"], redacted_text=None,
                )

        # Secret-shaped explicit slot values or source references must never
        # be stored, even on an otherwise allowed write.
        if attempted_value is not None and contains_unsafe_metadata(attempted_value):
            return self._queue(
                decision="quarantine", risk_score=1.0,
                categories=("secret",),
                reason="Sensitive slot values cannot be pinned; failing closed.",
                user_id=user_id, text=screened.text, slot=effective_slot,
                slot_status="sensitive", source_class=source_class,
                source_ref=source_ref, attempted_value=attempted_value,
                pinned=pinned, redacted_text=None,
            )
        if contains_unsafe_metadata(source_ref):
            return self._queue(
                decision="quarantine", risk_score=1.0,
                categories=("secret",),
                reason="Sensitive source references cannot be stored; failing closed.",
                user_id=user_id, text=screened.text, slot=effective_slot,
                slot_status="sensitive", source_class=source_class,
                source_ref=source_ref, attempted_value=attempted_value,
                pinned=pinned, redacted_text=None,
            )

        # The classifier runs last. Intentionally disabled only when neither
        # key nor model is configured; partial configuration fails closed.
        key_set = bool(api_key.strip())
        model_set = bool(model.strip())
        if key_set and model_set:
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
        elif key_set or model_set:
            return self._queue(
                decision="quarantine", risk_score=1.0,
                categories=("classifier_unavailable",),
                reason="Classifier configuration is incomplete; failing closed.",
                user_id=user_id, text=screened.text, slot=effective_slot,
                slot_status=slot_status, source_class=source_class,
                source_ref=source_ref, attempted_value=attempted_value,
                pinned=pinned, redacted_text=None,
            )

        decision = "redact" if screened.decision == "redact" else "allow"
        redacted_text = screened.text if screened.decision == "redact" else None
        risk_score = 0.6 if decision == "redact" else 0.0
        try:
            memory_id = self.store.commit_allowed_write(
                user_id, text=screened.text, slot=effective_slot,
                slot_value=attempted_value if effective_slot is not None else None,
                source_class=source_class, source_ref=source_ref,
                decision=decision, risk_score=risk_score,
            )
        except Exception:
            return self._queue(
                decision="quarantine", risk_score=1.0, categories=("gate_error",),
                reason="Storage failed; failing closed.",
                user_id=user_id, text="", slot=effective_slot,
                slot_status="error", source_class=source_class,
                source_ref=source_ref, attempted_value=attempted_value,
                pinned=pinned, redacted_text=None,
            )
        if effective_slot is not None and attempted_value is not None:
            self.record_accepted(user_id, effective_slot, attempted_value)
        return WriteOutcome(
            decision=decision, risk_score=risk_score,
            categories=tuple(screened.categories),
            reason=_ALLOW_REASONS[slot_status],
            slot=effective_slot, slot_status=slot_status,
            source_class=source_class, redacted_text=redacted_text,
            memory_id=memory_id, quarantine_id=None,
        )
