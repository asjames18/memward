"""Strictly playground-only FastAPI application for a local public demo.

This app is separate from :mod:`backend.main`. It intentionally does not expose
the dashboard, inspect, write, slot, event, quarantine, snapshot, rollback, or
approval APIs. No database is configured and no provider client is created.
"""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from backend.playground import PlaygroundRequest, run_playground

_UI_DIR = Path(__file__).resolve().parent.parent / "ui"
_ASSET_TYPES = {
    "demo.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "demo.js": "text/javascript; charset=utf-8",
}


def _asset(asset_name: str) -> Response:
    if asset_name not in _ASSET_TYPES:
        raise HTTPException(status_code=404, detail="Asset not found.")
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; font-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(
        (_UI_DIR / asset_name).read_text(encoding="utf-8"),
        media_type=_ASSET_TYPES[asset_name],
        headers=headers,
    )


def create_demo_app() -> FastAPI:
    """Create the isolated demo app; credentials and database are never read."""
    app = FastAPI(
        title="MemWard public playground", docs_url=None, redoc_url=None,
        openapi_url=None,
    )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _error: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": "Invalid request."})

    @app.get("/", include_in_schema=False)
    async def demo() -> Response:
        return _asset("demo.html")

    @app.get("/assets/{asset_name}", include_in_schema=False)
    async def asset(asset_name: str) -> Response:
        return _asset(asset_name)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/v1/playground/run")
    async def playground(body: PlaygroundRequest):
        try:
            result = run_playground(body.preset)
        except Exception:
            raise HTTPException(
                status_code=500, detail="The preset could not be completed."
            ) from None
        return JSONResponse(content=result, headers={"Cache-Control": "no-store"})

    return app


demo_app = create_demo_app()
