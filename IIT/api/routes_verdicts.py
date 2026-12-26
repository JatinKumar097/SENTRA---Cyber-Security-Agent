"""Verdict routes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from api.routes_events import get_storage
from core.storage import Storage

router = APIRouter()


@router.get("")
def list_verdicts(limit: int = 100, storage: Storage = Depends(get_storage)):
    return storage.list_verdicts(limit=limit)


@router.get("/{verdict_id}")
def get_verdict(verdict_id: str, storage: Storage = Depends(get_storage)):
    v = storage.get_verdict(verdict_id)
    if not v:
        raise HTTPException(404, "not found")
    return v
