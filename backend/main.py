"""HTTP interface for the MemWard memory firewall."""

import os
from contextlib import asynccontextmanager
from time import perf_counter
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from backend.engine import Inspection, Text, Verdict, inspect_memory
from backend.gate import SlotGate
from backend.store import SLOT_TYPES, SOURCE_CLASSES, Store


class TimedVerdict(Verdict):
    latency_ms: float


class WriteRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=256)
    text: Text
    slot: str | None = None
    slot_value: str | None = Field(default=None, max_length=8192)
    source_class: str
    source_ref: str = Field(min_length=1, max_length=512)

    @field_validator("slot")
    @classmethod
    def _validate_slot(cls, value: str | None):
        if value is not None and value not in SLOT_TYPES:
            raise ValueError("unsupported slot")
        return value

    @field_validator("source_class")
    @classmethod
    def _validate_source_class(cls, value: str):
        if value not in SOURCE_CLASSES:
            raise ValueError("unsupported source_class")
        return value


class WriteResponse(BaseModel):
    decision: Literal["allow", "redact", "quarantine", "block"]
    risk_score: float
    categories: list[str]
    reason: str
    slot: str | None
    slot_status: str
    source_class: str
    redacted_text: str | None = None
    memory_id: int | None = None
    quarantine_id: int | None = None


def _require_store(request: Request) -> Store:
    store = request.app.state.store
    if store is None:
        raise HTTPException(status_code=503, detail="Store is not configured.")
    return store


def create_app(
    *, store: Store | None = None, classifier_client: httpx.Client | None = None
) -> FastAPI:
    if store is None:
        db_path = os.getenv("MEMWARD_DB", "")
        if db_path:
            store = Store(db_path)

    owned_client = None
    client = classifier_client
    if client is None:
        owned_client = httpx.Client(timeout=2.0, trust_env=False)
        client = owned_client

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if owned_client is not None:
                owned_client.close()

    app = FastAPI(title="MemWard", lifespan=lifespan)
    app.state.classifier = client
    app.state.store = store
    app.state.gate = SlotGate(store) if store is not None else None

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, _error: RequestValidationError):
        # FastAPI's default validation body can reflect rejected memory text.
        detail = (
            "Invalid inspection request."
            if request.url.path == "/v1/inspect"
            else "Invalid request."
        )
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/v1/inspect", response_model=TimedVerdict)
    async def inspect(body: Inspection, request: Request) -> TimedVerdict:
        start = perf_counter()
        verdict = inspect_memory(
            body, client=request.app.state.classifier,
            api_key=os.getenv("FIREWORKS_API_KEY", ""), model=os.getenv("FIREWORKS_MODEL", ""),
        )
        return TimedVerdict(
            **verdict.model_dump(), latency_ms=round((perf_counter() - start) * 1000, 3)
        )

    @app.post("/v1/memories/write", response_model=WriteResponse)
    async def write_memory(body: WriteRequest, request: Request) -> WriteResponse:
        _require_store(request)
        gate = request.app.state.gate
        if gate is None:
            raise HTTPException(status_code=503, detail="Store is not configured.")
        try:
            outcome = gate.evaluate(
                user_id=body.user_id, text=body.text, slot=body.slot,
                slot_value=body.slot_value, source_class=body.source_class,
                source_ref=body.source_ref,
                classifier_client=request.app.state.classifier,
                api_key=os.getenv("FIREWORKS_API_KEY", ""),
                model=os.getenv("FIREWORKS_MODEL", ""),
            )
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid memory write request.")
        return WriteResponse(
            decision=outcome.decision, risk_score=outcome.risk_score,
            categories=list(outcome.categories), reason=outcome.reason,
            slot=outcome.slot, slot_status=outcome.slot_status,
            source_class=outcome.source_class, redacted_text=outcome.redacted_text,
            memory_id=outcome.memory_id, quarantine_id=outcome.quarantine_id,
        )

    @app.get("/v1/slots/{user_id}")
    async def get_slots(user_id: str, request: Request):
        store = _require_store(request)
        try:
            slots = store.list_slots(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_id, "slots": slots}

    @app.get("/v1/events")
    async def get_events(user_id: str, request: Request):
        store = _require_store(request)
        try:
            events = store.list_audit_events(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_id, "events": events}

    @app.get("/v1/quarantine")
    async def get_quarantine(user_id: str, request: Request):
        store = _require_store(request)
        try:
            items = store.list_pending_quarantine_items(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_id, "items": items}

    @app.post("/v1/quarantine/{item_id}/approve")
    async def approve_quarantine(item_id: int, request: Request):
        store = _require_store(request)
        try:
            item = store.get_quarantine_item(item_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid quarantine item ID.")
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantine item not found.")
        if item["status"] != "pending":
            raise HTTPException(status_code=409, detail="Quarantine item already resolved.")
        payload = item["payload"]
        if payload.get("decision") == "block":
            raise HTTPException(status_code=409, detail="Blocked writes cannot be approved.")
        user_id = payload["user_id"]
        slot = payload.get("slot")
        value = payload.get("slot_value")
        source_class = payload["source_class"]
        source_ref = payload["source_ref"]
        text = payload.get("text", "")
        try:
            memory_id = store.save_memory(
                user_id, text=text, slot=slot,
                source_class=source_class, source_ref=source_ref,
            )
            if slot is not None and value is not None:
                store.pin_slot(
                    user_id, slot=slot, value=value,
                    source_class=source_class, source_ref=source_ref,
                )
            store.resolve_quarantine_item(item_id, resolution="approved")
        except ValueError:
            raise HTTPException(status_code=422, detail="Quarantine item cannot be applied.")
        return {
            "id": item_id, "status": "approved", "memory_id": memory_id,
            "slot": slot, "value": value, "source_class": source_class,
        }

    @app.post("/v1/quarantine/{item_id}/reject")
    async def reject_quarantine(item_id: int, request: Request):
        store = _require_store(request)
        try:
            item = store.get_quarantine_item(item_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid quarantine item ID.")
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantine item not found.")
        try:
            store.resolve_quarantine_item(item_id, resolution="rejected")
        except ValueError:
            raise HTTPException(status_code=409, detail="Quarantine item already resolved.")
        return {"id": item_id, "status": "rejected"}

    return app


app = create_app()
