"""Event ingestion routes."""
from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from core.config import Config
from core.event_bus import EventBus
from core.models import EventKind, EventSource, SecurityEvent
from core.storage import Storage
from analysis.verdict_engine import VerdictEngine
from protection.url_blocker import apply_block

router = APIRouter()

# Shared singletons (set via configure())
_storage: Storage | None = None
_bus: EventBus | None = None
_config: Config | None = None
_verdict_engine: VerdictEngine | None = None


def configure(storage: Storage, bus: EventBus, config: Config) -> None:
    global _storage, _bus, _config, _verdict_engine
    _storage, _bus, _config = storage, bus, config
    _verdict_engine = VerdictEngine()


def get_storage() -> Storage:
    if _storage is None:
        raise HTTPException(500, "storage not configured")
    return _storage


def get_bus() -> EventBus:
    if _bus is None:
        raise HTTPException(500, "bus not configured")
    return _bus


def get_verdict_engine() -> VerdictEngine:
    if _verdict_engine is None:
        raise HTTPException(500, "verdict engine not configured")
    return _verdict_engine


class EventIn(BaseModel):
    source: str
    kind: str
    payload: Dict[str, Any]
    severity: str | None = None


@router.post("/ingest")
def ingest_event(body: EventIn, storage: Storage = Depends(get_storage), bus: EventBus = Depends(get_bus), engine: VerdictEngine = Depends(get_verdict_engine)):
    try:
        src = EventSource(body.source)
        kind = EventKind(body.kind)
    except ValueError as e:
        raise HTTPException(400, str(e))
    ev = SecurityEvent(source=src, kind=kind, payload=body.payload, severity=body.severity)
    storage.insert_event(ev)
    bus.publish("event", ev)

    # Evaluate URL visits for threat verdicts and auto-block
    if kind == EventKind.URL_VISIT:
        url = body.payload.get("url", "")
        confirmed_bad = body.payload.get("confirmed_bad", False)
        verdict = engine.evaluate_url(ev.id, url, confirmed_bad=confirmed_bad)
        storage.insert_verdict(verdict)

        # Auto-block confirmed threats without user confirmation
        if engine.should_auto_block(verdict, url):
            host = _host_from_url(url)
            if host:
                ok, msg = apply_block(host)
                from core.models import Action, ActionType, ActionStatus, now_utc
                action = Action(
                    verdict_id=verdict.id,
                    action_type=ActionType.BLOCK_URL,
                    target=host,
                    reversible=True,
                    status=ActionStatus.APPLIED if ok else ActionStatus.FAILED,
                    applied_at=now_utc() if ok else None,
                    notes=msg,
                )
                storage.insert_action(action)

    return {"id": ev.id, "ts": ev.ts.isoformat()}


def _host_from_url(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


@router.get("")
def list_events(limit: int = 100, storage: Storage = Depends(get_storage)):
    return storage.list_events(limit=limit)


@router.get("/{event_id}")
def get_event(event_id: str, storage: Storage = Depends(get_storage)):
    ev = storage.get_event(event_id)
    if not ev:
        raise HTTPException(404, "not found")
    return ev
