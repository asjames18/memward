"""HTTP interface for the MemWard memory firewall."""

import os
from contextlib import asynccontextmanager
from pathlib import Path
from time import perf_counter
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, field_validator

from backend.engine import Inspection, Text, Verdict, inspect_memory
from backend.gate import SlotGate
from backend.playground import PlaygroundRequest, run_playground
from backend.store import (
    SLOT_TYPES,
    SOURCE_CLASSES,
    QuarantineAlreadyResolved,
    QuarantineBlocked,
    QuarantineMaskedValue,
    QuarantineUnsafePayload,
    Store,
    UnsafeCheckpoint,
    user_scope_key,
)


class TimedVerdict(Verdict):
    latency_ms: float


class ProvenanceRequest(BaseModel):
    source_class: str
    source_ref: str = Field(min_length=1, max_length=512)

    @field_validator("source_class")
    @classmethod
    def _validate_source_class(cls, value: str):
        if value not in SOURCE_CLASSES:
            raise ValueError("unsupported source_class")
        return value


class WriteRequest(ProvenanceRequest):
    user_id: str = Field(min_length=1, max_length=256)
    text: Text
    slot: str | None = None
    slot_value: str | None = Field(default=None, max_length=8192)

    @field_validator("slot")
    @classmethod
    def _validate_slot(cls, value: str | None):
        if value is not None and value not in SLOT_TYPES:
            raise ValueError("unsupported slot")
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
    ui_dir = Path(__file__).resolve().parent.parent / "ui"
    asset_types = {
        "index.html": "text/html; charset=utf-8",
        "styles.css": "text/css; charset=utf-8",
        "app.js": "text/javascript; charset=utf-8",
    }

    def _dashboard_asset(asset_name: str) -> Response:
        media_type = asset_types.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=404, detail="Dashboard asset not found.")
        return Response(
            (ui_dir / asset_name).read_text(encoding="utf-8"),
            media_type=media_type,
            headers={
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "connect-src 'self'; img-src 'self'; font-src 'self'; "
                    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
                ),
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/", include_in_schema=False)
    async def dashboard():
        return _dashboard_asset("index.html")

    @app.get("/assets/{asset_name}", include_in_schema=False)
    async def dashboard_asset(asset_name: str):
        return _dashboard_asset(asset_name)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, _error: RequestValidationError):
        # FastAPI's default validation body can reflect rejected memory text.
        detail = (
            "Invalid inspection request."
            if request.url.path == "/v1/inspect"
            else "Invalid request."
        )
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.post("/v1/playground/run")
    async def playground(body: PlaygroundRequest):
        try:
            result = run_playground(body.preset)
        except Exception:
            raise HTTPException(status_code=500, detail="Playground run could not be verified.") from None
        return JSONResponse(content=result, headers={"Cache-Control": "no-store"})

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

    @app.delete("/v1/memories/{user_id}/{memory_id}")
    async def delete_memory(user_id: str, memory_id: int, body: ProvenanceRequest,
                            request: Request):
        store = _require_store(request)
        try:
            result = store.delete_memory(
                user_id, memory_id, source_class=body.source_class, source_ref=body.source_ref
            )
        except UnsafeCheckpoint:
            raise HTTPException(status_code=409, detail="Memory state cannot be safely checkpointed.")
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid memory delete request.")
        except Exception:
            raise HTTPException(status_code=500, detail="Memory deletion failed.") from None
        if result is None:
            raise HTTPException(status_code=404, detail="Memory not found.")
        if result == "refused":
            return JSONResponse(status_code=403, content={
                "decision": "block", "categories": ["consolidation_refused"],
                "detail": "Insufficient source trust to delete memory.",
            })
        return {"memory_id": memory_id, "status": "deleted"}

    @app.get("/v1/snapshots/{user_id}")
    async def list_snapshots(user_id: str, request: Request):
        store = _require_store(request)
        try:
            snapshots = store.list_checkpoints(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        except Exception:
            raise HTTPException(status_code=500, detail="Snapshot listing failed.") from None
        return {"user_id": user_scope_key(user_id), "snapshots": snapshots}

    @app.post("/v1/rollback/{snapshot_id}")
    async def rollback(snapshot_id: int, user_id: str, request: Request):
        store = _require_store(request)
        try:
            result = store.rollback(user_id, snapshot_id)
        except UnsafeCheckpoint:
            raise HTTPException(status_code=409, detail="Memory state cannot be safely restored.")
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid rollback request.")
        except Exception:
            raise HTTPException(status_code=500, detail="Rollback failed.") from None
        if result is None:
            raise HTTPException(status_code=404, detail="Snapshot not found.")
        request.app.state.gate.record_rollback(user_id, result["slots"])
        return {"status": "restored", "snapshot_id": snapshot_id,
                "undo_snapshot_id": result["undo_snapshot_id"]}

    @app.get("/v1/slots/{user_id}")
    async def get_slots(user_id: str, request: Request):
        store = _require_store(request)
        try:
            slots = store.list_slots(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_scope_key(user_id), "slots": slots}

    @app.get("/v1/events")
    async def get_events(user_id: str, request: Request):
        store = _require_store(request)
        try:
            events = store.list_audit_events(user_id, include_mutations=True)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_scope_key(user_id), "events": events}

    @app.get("/v1/quarantine")
    async def get_quarantine(user_id: str, request: Request):
        store = _require_store(request)
        try:
            items = store.list_pending_quarantine_items(user_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid user ID.")
        return {"user_id": user_scope_key(user_id), "items": items}

    @app.post("/v1/quarantine/{item_id}/approve")
    async def approve_quarantine(item_id: int, user_id: str, request: Request):
        store = _require_store(request)
        try:
            result = store.approve_quarantine_item(item_id, user_id=user_id)
        except QuarantineBlocked:
            raise HTTPException(status_code=409, detail="Blocked writes cannot be approved.")
        except QuarantineUnsafePayload:
            raise HTTPException(
                status_code=409,
                detail="Unsafe quarantine payloads cannot be approved.",
            )
        except QuarantineMaskedValue:
            raise HTTPException(status_code=409, detail="Masked slot values cannot be approved.")
        except QuarantineAlreadyResolved:
            raise HTTPException(status_code=409, detail="Quarantine item already resolved.")
        except ValueError:
            raise HTTPException(status_code=422, detail="Quarantine item cannot be applied.")
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="Quarantine approval failed; no changes were applied.",
            )
        if result is None:
            raise HTTPException(status_code=404, detail="Quarantine item not found.")
        gate = request.app.state.gate
        if (
            gate is not None
            and result.get("slot") is not None
            and result.get("value") is not None
        ):
            gate.record_accepted(user_id, result["slot"], result["value"])
        return {
            "id": result["id"], "status": result["status"],
            "memory_id": result["memory_id"], "slot": result["slot"],
            "value": result["value"], "source_class": result["source_class"],
        }

    @app.post("/v1/quarantine/{item_id}/reject")
    async def reject_quarantine(item_id: int, user_id: str, request: Request):
        store = _require_store(request)
        try:
            result = store.reject_quarantine_item(item_id, user_id=user_id)
        except QuarantineAlreadyResolved:
            raise HTTPException(status_code=409, detail="Quarantine item already resolved.")
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid quarantine request.")
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="Quarantine rejection failed; no changes were applied.",
            )
        if result is None:
            raise HTTPException(status_code=404, detail="Quarantine item not found.")
        return {"id": result["id"], "status": result["status"]}

    return app


app = create_app()
