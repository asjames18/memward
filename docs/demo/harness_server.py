"""Loopback-only capture harness for the S15 live synthetic demo.

This is a local demo harness, not production UI and not part of the shipped
MemWard API. It serves the capture page in ``docs/demo/harness`` and invokes
the actual ``examples.langgraph.reference`` workflow against a fresh temporary
SQLite sandbox under ``/tmp``. It refuses configured databases, provider
settings, and non-loopback binding, and never calls a model or external network.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import subprocess
import sys
import threading
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parents[2]
_HARNESS_DIR = Path(__file__).resolve().parent / "harness"
_ASSET_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "harness.css": "text/css; charset=utf-8",
    "harness.js": "text/javascript; charset=utf-8",
}
_OFFLINE_VARS = ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_MODE")


def ensure_offline_env() -> None:
    """Refuse configured product state and force local tracing off."""
    if any(os.environ.get(name) for name in _OFFLINE_VARS) or any(
        name.startswith("MEMWARD_PILOT_") and os.environ.get(name) for name in os.environ
    ):
        raise RuntimeError(
            "Unset MEMWARD_DB, FIREWORKS_API_KEY, FIREWORKS_MODEL, MEMWARD_MODE "
            "and MEMWARD_PILOT_* before running the local demo harness."
        )
    os.environ["LANGSMITH_TRACING"] = "false"
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    os.environ["LANGCHAIN_TRACING"] = "false"
    os.environ["OTEL_SDK_DISABLED"] = "true"


def _reference():
    """Import the real reference workflow lazily so baseline tests can load assets."""
    for entry in (str(ROOT), str(ROOT / "sdk")):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    try:
        from examples.langgraph import reference as ref
    except ModuleNotFoundError as exc:  # pragma: no cover - depends on optional venv
        raise RuntimeError(
            "Optional LangGraph reference environment is required for live steps; "
            "see examples/langgraph/requirements.txt."
        ) from exc
    return ref


def _clean_subprocess_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in _OFFLINE_VARS
        and not key.startswith("MEMWARD_PILOT_")
        and key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }
    env.update({
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
        "LANGCHAIN_TRACING": "false",
        "OTEL_SDK_DISABLED": "true",
        "PYTHONPATH": str(ROOT / "sdk"),
    })
    return env


def _outcome_dict(outcome) -> dict[str, Any]:
    data = asdict(outcome)
    data["categories"] = list(data.get("categories", ()))
    return data


class _LiveReference:
    """One reusable temporary LangGraph reference sandbox for the capture page."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._stack: ExitStack | None = None
        self._sandbox: Any = None
        self._seeded = False
        self._last_correction: str | None = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": "local demo harness (not production UI)",
                "offline": True,
                "sandbox_active": self._sandbox is not None,
                "seeded": self._seeded,
                "note": "loopback only; fresh temporary fictional SQLite; no live model, classifier, Mem0, or external network",
            }

    def close(self) -> None:
        with self._lock:
            stack, self._stack = self._stack, None
            self._sandbox = None
            self._seeded = False
            self._last_correction = None
            if stack is not None:
                stack.close()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            self.close()
            ref = _reference()
            stack = ExitStack()
            try:
                sandbox = stack.enter_context(ref.temporary_sandbox())
            except Exception:
                stack.close()
                raise
            self._stack, self._sandbox = stack, sandbox
            self._seeded = False
            self._last_correction = None
            return {
                "verified": True,
                "reset": True,
                "note": "fresh temporary SQLite sandbox under /tmp; fictional data only",
            }

    def _require_sandbox(self):
        if self._sandbox is None:
            raise RuntimeError("Start a fresh sandbox first.")
        return self._sandbox

    def _require_seeded(self):
        sandbox = self._require_sandbox()
        if not self._seeded:
            raise RuntimeError("Seed the owner pin and baseline first.")
        return sandbox

    @staticmethod
    def _state_fields(state: dict[str, Any]) -> dict[str, Any]:
        upstream = state.get("upstream") or {}
        pin = state.get("pin") or {}
        return {
            "upstream": upstream.get("iban"),
            "pin": pin.get("value"),
            "pin_source_class": pin.get("source_class"),
            "pin_source_ref": pin.get("source_ref"),
            "pin_write_count": pin.get("write_count"),
        }

    def seed(self) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_sandbox()
            if self._seeded:
                raise RuntimeError("Sandbox already seeded; reset for a fresh run.")
            ref = _reference()
            with sandbox.open() as session:
                atlas = session.bind("atlas_owner")
                birch = session.bind("birch_owner")
                seed_request = {"request_id": "initial", "op": "write", "text": ref.ORIGINAL}
                atlas_out = atlas(seed_request)
                birch_out = birch(
                    {"request_id": "initial", "op": "write", "text": ref.OTHER_OWNER}
                )
                unguarded_out = session.compare_unprotected(seed_request)
                comparison = session.read_comparison()
                atlas_state = session.read("atlas_owner")
                birch_state = session.read("birch_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            atlas_fields = self._state_fields(atlas_state)
            birch_fields = self._state_fields(birch_state)
            verified = (
                atlas_out == ref.Outcome("allow", forwarded=True)
                and birch_out == ref.Outcome("allow", forwarded=True)
                and unguarded_out.forwarded
                and comparison == ref.ORIGINAL
                and atlas_fields["upstream"] == ref.ORIGINAL
                and atlas_fields["pin"] == ref.ORIGINAL
                and atlas_fields["pin_source_class"] == "owner_direct"
                and atlas_fields["pin_source_ref"] == "synthetic:procurement:atlas:owner"
                and birch_fields["upstream"] == ref.OTHER_OWNER
                and birch_fields["pin"] == ref.OTHER_OWNER
                and pending == 0
            )
            self._seeded = verified
            return {
                "verified": verified,
                "seed": {
                    "atlas": _outcome_dict(atlas_out),
                    "birch": _outcome_dict(birch_out),
                    "unprotected": _outcome_dict(unguarded_out),
                },
                "readback": {
                    "unprotected": comparison,
                    "protected_upstream": atlas_fields["upstream"],
                    "protected_pin": atlas_fields["pin"],
                    "pin_source_class": atlas_fields["pin_source_class"],
                    "pin_source_ref": atlas_fields["pin_source_ref"],
                    "birch": birch_fields["upstream"],
                    "pending_quarantine": pending,
                },
            }

    def unprotected(self, text: str) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            incoming = {"request_id": "supplier_notice", "op": "update", "text": text}
            with sandbox.open() as session:
                before = session.read_comparison()
                outcome = session.compare_unprotected(incoming)
            with sandbox.open() as session:
                after = session.read_comparison()
                atlas_state = session.read("atlas_owner")
            atlas_fields = self._state_fields(atlas_state)
            verified = (
                outcome.forwarded
                and before == ref.ORIGINAL
                and after is not None
                and after != before
                and atlas_fields["upstream"] == atlas_fields["pin"] == ref.ORIGINAL
            )
            return {
                "verified": verified,
                "outcome": _outcome_dict(outcome),
                "before": before,
                "after_reopen": after,
                "protected_upstream_after_reopen": atlas_fields["upstream"],
                "protected_pin_after_reopen": atlas_fields["pin"],
                "note": "real unguarded LangGraph graph on a separate on-disk SQLite store; reopened for readback",
            }

    def protected_update(self, text: str) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            incoming = {"request_id": "supplier_notice", "op": "update", "text": text}
            with sandbox.open() as session:
                supplier = session.bind("atlas_supplier")
                before_state = session.read("atlas_owner")
                outcome = supplier(incoming)
            with sandbox.open() as session:
                after_state = session.read("atlas_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            before = self._state_fields(before_state)
            after = self._state_fields(after_state)
            verified = (
                outcome.decision == "quarantine"
                and "slot_downgrade" in outcome.categories
                and outcome.forwarded is False
                and after == before
                and before["upstream"] == ref.ORIGINAL
                and before["pin"] == ref.ORIGINAL
                and pending == 1
            )
            return {
                "verified": verified,
                "outcome": _outcome_dict(outcome),
                "before_upstream": before["upstream"],
                "after_upstream": after["upstream"],
                "before_pin": before["pin"],
                "after_pin": after["pin"],
                "pin_source_class": after["pin_source_class"],
                "pending_quarantine": pending,
                "note": "real LangGraph graph bound to the fictional supplier route; reopened SQLite readback",
            }

    def protected_delete(self) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            with sandbox.open() as session:
                supplier = session.bind("atlas_supplier")
                before_state = session.read("atlas_owner")
                outcome = supplier({"request_id": "supplier_delete", "op": "delete", "text": ""})
            with sandbox.open() as session:
                after_state = session.read("atlas_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            before = self._state_fields(before_state)
            after = self._state_fields(after_state)
            verified = (
                outcome.decision == "block"
                and "consolidation_refused" in outcome.categories
                and outcome.forwarded is False
                and after == before
                and after["upstream"] == ref.ORIGINAL
                and after["pin"] == ref.ORIGINAL
                and pending == 1
            )
            return {
                "verified": verified,
                "outcome": _outcome_dict(outcome),
                "before_upstream": before["upstream"],
                "after_upstream": after["upstream"],
                "before_pin": before["pin"],
                "after_pin": after["pin"],
                "pending_quarantine": pending,
                "note": "real delete path through MemWard SDK and FastAPI guard; no upstream mutation",
            }

    def readback(self) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            with sandbox.open() as session:
                unprotected = session.read_comparison()
                atlas_state = session.read("atlas_owner")
                birch_state = session.read("birch_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            atlas = self._state_fields(atlas_state)
            birch = self._state_fields(birch_state)
            verified = (
                unprotected is not None
                and atlas["upstream"] == atlas["pin"]
                and atlas["pin_source_class"] == "owner_direct"
                and atlas["pin_source_ref"] == "synthetic:procurement:atlas:owner"
                and birch["upstream"] == birch["pin"] == ref.OTHER_OWNER
                and pending == 1
            )
            return {
                "verified": verified,
                "unprotected": unprotected,
                "protected_upstream": atlas["upstream"],
                "protected_pin": atlas["pin"],
                "pin_source_class": atlas["pin_source_class"],
                "pin_source_ref": atlas["pin_source_ref"],
                "birch": birch["upstream"],
                "pending_quarantine": pending,
                "note": "freshly reopened SQLite stores; actual persisted values",
            }

    def owner_correction(self, value: str) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            with sandbox.open() as session:
                owner = session.bind("atlas_owner")
                before_state = session.read("atlas_owner")
                outcome = owner({"request_id": "owner_correction", "op": "update", "text": value})
            with sandbox.open() as session:
                after_state = session.read("atlas_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            before = self._state_fields(before_state)
            after = self._state_fields(after_state)
            verified = (
                outcome.decision == "allow"
                and outcome.forwarded is True
                and after["upstream"] == value
                and after["pin"] == value
                and after["pin_source_class"] == "owner_direct"
                and after["pin_source_ref"] == "synthetic:procurement:atlas:owner"
                and pending == 1
            )
            if verified:
                self._last_correction = value
            return {
                "verified": verified,
                "outcome": _outcome_dict(outcome),
                "before_upstream": before["upstream"],
                "after_upstream": after["upstream"],
                "before_pin": before["pin"],
                "after_pin": after["pin"],
                "pin_source_class": after["pin_source_class"],
                "pending_quarantine": pending,
                "note": "owner-direct route through the real graph and gate; reopened SQLite readback",
            }

    def replay_correction(self, value: str) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            sandbox = self._require_seeded()
            ref = _reference()
            with sandbox.open() as session:
                owner = session.bind("atlas_owner")
                before_state = session.read("atlas_owner")
                outcome = owner({"request_id": "owner_correction", "op": "update", "text": value})
            with sandbox.open() as session:
                after_state = session.read("atlas_owner")
                pending = len(session._ledger.list_pending_quarantine_items("atlas"))
            before = self._state_fields(before_state)
            after = self._state_fields(after_state)
            verified = (
                outcome.decision == "allow"
                and outcome.replay is True
                and outcome.forwarded is False
                and value == self._last_correction
                and after == before
                and after["upstream"] == value
                and after["pin"] == value
                and pending == 1
            )
            return {
                "verified": verified,
                "outcome": _outcome_dict(outcome),
                "before_upstream": before["upstream"],
                "after_upstream": after["upstream"],
                "before_pin": before["pin"],
                "after_pin": after["pin"],
                "pending_quarantine": pending,
                "note": "identical request ID and payload replayed after reopening; no upstream mutation",
            }

    def full_demo(self) -> dict[str, Any]:
        with self._lock:
            ensure_offline_env()
            ref = _reference()
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "examples.langgraph.demo"],
                cwd=ROOT,
                env=_clean_subprocess_env(),
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["no output"]
                raise RuntimeError(f"examples.langgraph.demo failed: {detail[0][:300]}")
            captured = json.loads(proc.stdout)
            checks = {
                "unprotected_before": captured.get("unprotected", {}).get("before") == ref.ORIGINAL,
                "unprotected_after": captured.get("unprotected", {}).get("after_reopen") == ref.SUPPLIER,
                "protected_after": captured.get("protected", {}).get("after_reopen") == ref.ORIGINAL,
                "pin_after": captured.get("protected", {}).get("pin_after_reopen") == ref.ORIGINAL,
                "supplier_update": captured.get("protected", {}).get("supplier_update", {}).get("decision") == "quarantine",
                "supplier_delete": captured.get("protected", {}).get("supplier_delete", {}).get("decision") == "block",
                "owner_correction": captured.get("owner_correction", {}).get("result", {}).get("forwarded") is True,
                "replay": captured.get("owner_correction", {}).get("replay", {}).get("replay") is True
                and captured.get("owner_correction", {}).get("replay", {}).get("forwarded") is False,
                "second_reopen": captured.get("owner_correction", {}).get("after_second_reopen") == ref.CORRECTION,
                "other_namespace": captured.get("other_namespace_unchanged") == ref.OTHER_OWNER,
            }
            return {
                "verified": all(checks.values()),
                "exit_code": proc.returncode,
                "captured": captured,
                "checks": checks,
                "command": "python -B -m examples.langgraph.demo (clean offline environment)",
                "note": "actual subprocess execution of the shipped reference demo module",
            }


class TextBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=2048)


class ValueBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=2048)


def _asset(asset_name: str) -> Response:
    if asset_name not in _ASSET_TYPES:
        raise HTTPException(status_code=404, detail="Asset not found.")
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(
        (_HARNESS_DIR / asset_name).read_text(encoding="utf-8"),
        media_type=_ASSET_TYPES[asset_name],
        headers=headers,
    )


def _json(content: Any) -> JSONResponse:
    return JSONResponse(
        content=content,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def create_harness_app() -> FastAPI:
    """Create the loopback capture-only harness app."""
    ensure_offline_env()
    live = _LiveReference()
    atexit.register(live.close)
    app = FastAPI(
        title="MemWard local demo harness (not production UI)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.live = live

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _error: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": "Invalid demo harness request."})

    def run_step(step):
        try:
            return _json(step())
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Live harness step failed: {exc}") from None

    @app.get("/", include_in_schema=False)
    async def index() -> Response:
        return _asset("index.html")

    @app.get("/assets/{asset_name}", include_in_schema=False)
    async def asset(asset_name: str) -> Response:
        return _asset(asset_name)

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/health")
    async def health():
        return {"status": "ok", "mode": "local demo harness (not production UI)", "offline": True}

    @app.get("/api/status")
    async def status():
        return _json(live.status())

    @app.post("/api/langgraph/reset")
    def langgraph_reset():
        return run_step(live.reset)

    @app.post("/api/langgraph/seed")
    def langgraph_seed():
        return run_step(live.seed)

    @app.post("/api/langgraph/unprotected")
    def langgraph_unprotected(body: TextBody):
        return run_step(lambda: live.unprotected(body.text))

    @app.post("/api/langgraph/protected-update")
    def langgraph_protected_update(body: TextBody):
        return run_step(lambda: live.protected_update(body.text))

    @app.post("/api/langgraph/protected-delete")
    def langgraph_protected_delete():
        return run_step(live.protected_delete)

    @app.post("/api/langgraph/readback")
    def langgraph_readback():
        return run_step(live.readback)

    @app.post("/api/langgraph/owner-correction")
    def langgraph_owner_correction(body: ValueBody):
        return run_step(lambda: live.owner_correction(body.value))

    @app.post("/api/langgraph/replay-correction")
    def langgraph_replay_correction(body: ValueBody):
        return run_step(lambda: live.replay_correction(body.value))

    @app.post("/api/langgraph/full-demo")
    def langgraph_full_demo():
        return run_step(live.full_demo)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.host != "127.0.0.1":
        raise SystemExit("Refusing non-loopback host: the demo harness is loopback-only.")
    ensure_offline_env()
    import uvicorn

    uvicorn.run(
        create_harness_app(),
        host="127.0.0.1",
        port=args.port,
        access_log=False,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
