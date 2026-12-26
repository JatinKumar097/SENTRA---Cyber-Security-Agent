"""FastAPI application factory for SENTRA local API."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes_events import router as events_router
from api.routes_verdicts import router as verdicts_router
from api.routes_actions import router as actions_router


def create_app() -> FastAPI:
    app = FastAPI(title="SENTRA Autonomous", version="0.1.0")
    # Localhost-only by design; allow extension origin
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["chrome-extension://*", "http://127.0.0.1", "http://localhost"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(events_router, prefix="/events", tags=["events"])
    app.include_router(verdicts_router, prefix="/verdicts", tags=["verdicts"])
    app.include_router(actions_router, prefix="/actions", tags=["actions"])

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "sentra"}

    return app
