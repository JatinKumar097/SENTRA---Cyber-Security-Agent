"""Core data models for SENTRA Autonomous."""
from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class EventSource(str, enum.Enum):
    BROWSER = "browser"
    DOWNLOAD = "download"
    NETWORK = "network"
    SYSTEM = "system"


class EventKind(str, enum.Enum):
    URL_VISIT = "url_visit"
    DOWNLOAD_START = "download_start"
    DOWNLOAD_COMPLETE = "download_complete"
    CONNECTION = "connection"
    PROCESS_START = "process_start"


class VerdictSource(str, enum.Enum):
    CONFIRMED_INTEL = "confirmed_intel"
    HEURISTIC = "heuristic"
    ML_PREDICTION = "ml_prediction"
    USER_OVERRIDE = "user_override"


class VerdictLabel(str, enum.Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class ActionType(str, enum.Enum):
    BLOCK_URL = "block_url"
    QUARANTINE_DOWNLOAD = "quarantine_download"
    ISOLATE_NETWORK = "isolate_network"
    ALERT_ONLY = "alert_only"


class ActionStatus(str, enum.Enum):
    PENDING = "pending"
    APPLIED = "applied"
    REVERTED = "reverted"
    REJECTED = "rejected"
    FAILED = "failed"


@dataclass
class SecurityEvent:
    source: EventSource
    kind: EventKind
    payload: Dict[str, Any]
    id: str = field(default_factory=new_id)
    ts: datetime = field(default_factory=now_utc)
    severity: Optional[str] = None

    def to_row(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts.isoformat(),
            "source": self.source.value,
            "kind": self.kind.value,
            "payload": _json_dumps(self.payload),
            "severity": self.severity,
        }


@dataclass
class ThreatVerdict:
    event_id: str
    score: float                      # 0.0 .. 1.0
    label: VerdictLabel
    source: VerdictSource             # provenance of the verdict
    evidence: List[str] = field(default_factory=list)
    id: str = field(default_factory=new_id)
    ts: datetime = field(default_factory=now_utc)

    def to_row(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "ts": self.ts.isoformat(),
            "score": self.score,
            "label": self.label.value,
            "source": self.source.value,
            "evidence": _json_dumps(self.evidence),
        }


@dataclass
class Action:
    verdict_id: str
    action_type: ActionType
    target: str
    reversible: bool = True
    status: ActionStatus = ActionStatus.PENDING
    id: str = field(default_factory=new_id)
    applied_at: Optional[datetime] = None
    reverted_at: Optional[datetime] = None
    notes: Optional[str] = None

    def to_row(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "verdict_id": self.verdict_id,
            "action_type": self.action_type.value,
            "target": self.target,
            "reversible": int(self.reversible),
            "status": self.status.value,
            "applied_at": self.applied_at.isoformat() if self.applied_at else None,
            "reverted_at": self.reverted_at.isoformat() if self.reverted_at else None,
            "notes": self.notes,
        }


def _json_dumps(obj: Any) -> str:
    import json
    return json.dumps(obj, default=str)
