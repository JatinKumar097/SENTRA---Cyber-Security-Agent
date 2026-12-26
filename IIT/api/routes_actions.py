"""Action routes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from api.routes_events import get_storage
from core.storage import Storage

router = APIRouter()


@router.get("")
def list_actions(limit: int = 100, storage: Storage = Depends(get_storage)):
    return storage.list_actions(limit=limit)


@router.get("/blocked")
def list_blocked(storage: Storage = Depends(get_storage)):
    """Return all URL block actions (blocked targets), most recent first."""
    return storage.list_blocked()


@router.get("/{action_id}")
def get_action(action_id: str, storage: Storage = Depends(get_storage)):
    rows = storage.list_actions(limit=1000)
    for row in rows:
        if row["id"] == action_id:
            return row
    raise HTTPException(404, "not found")
