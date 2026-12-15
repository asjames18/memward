"""HTTP interface for the Day 1 memory firewall."""

import os
from contextlib import asynccontextmanager
from time import perf_counter

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.engine import Inspection, Verdict, inspect_memory


@asynccontextmanager
async def lifespan(app: FastAPI):
    with httpx.Client(timeout=2.0, trust_env=False) as client:
        app.state.classifier = client
        yield


app = FastAPI(title="MemWard", lifespan=lifespan)


class TimedVerdict(Verdict):
    latency_ms: float


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _error: RequestValidationError):
    # FastAPI's default validation body can reflect the rejected memory text.
    return JSONResponse(status_code=422, content={"detail": "Invalid inspection request."})


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/inspect", response_model=TimedVerdict)
def inspect(body: Inspection, request: Request) -> TimedVerdict:
    start = perf_counter()
    verdict = inspect_memory(
        body, client=request.app.state.classifier,
        api_key=os.getenv("FIREWORKS_API_KEY", ""), model=os.getenv("FIREWORKS_MODEL", ""),
    )
    return TimedVerdict(**verdict.model_dump(), latency_ms=round((perf_counter() - start) * 1000, 3))
