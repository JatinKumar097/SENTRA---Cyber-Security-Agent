"""SQLite storage layer for SENTRA Autonomous."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from core.models import Action, ActionStatus, SecurityEvent, ThreatVerdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    severity TEXT
);
CREATE TABLE IF NOT EXISTS verdicts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    score REAL NOT NULL,
    label TEXT NOT NULL,
    source TEXT NOT NULL,
    evidence TEXT NOT NULL,
    FOREIGN KEY (event_id) REFERENCES events(id)
);
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY,
    verdict_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    reversible INTEGER NOT NULL,
    status TEXT NOT NULL,
    applied_at TEXT,
    reverted_at TEXT,
    notes TEXT,
    FOREIGN KEY (verdict_id) REFERENCES verdicts(id)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_verdicts_event ON verdicts(event_id);
CREATE INDEX IF NOT EXISTS idx_actions_verdict ON actions(verdict_id);
"""


class Storage:
    def __init__(self, db_path: str | Path = "data/sentra.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    # ---- events ----
    def insert_event(self, event: SecurityEvent) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO events (id, ts, source, kind, payload, severity) VALUES (?,?,?,?,?,?)",
                (event.id, event.ts.isoformat(), event.source.value, event.kind.value,
                 json.dumps(event.payload, default=str), event.severity),
            )

    def get_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            return dict(row) if row else None

    def list_events(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY ts DESC LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- verdicts ----
    def insert_verdict(self, verdict: ThreatVerdict) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO verdicts (id, event_id, ts, score, label, source, evidence) VALUES (?,?,?,?,?,?,?)",
                (verdict.id, verdict.event_id, verdict.ts.isoformat(), verdict.score,
                 verdict.label.value, verdict.source.value, json.dumps(verdict.evidence)),
            )

    def get_verdict(self, verdict_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM verdicts WHERE id=?", (verdict_id,)).fetchone()
            return dict(row) if row else None

    def list_verdicts(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM verdicts ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- actions ----
    def insert_action(self, action: Action) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO actions (id, verdict_id, action_type, target, reversible, status, applied_at, reverted_at, notes) VALUES (?,?,?,?,?,?,?,?,?)",
                (action.id, action.verdict_id, action.action_type.value, action.target,
                 int(action.reversible), action.status.value,
                 action.applied_at.isoformat() if action.applied_at else None,
                 action.reverted_at.isoformat() if action.reverted_at else None,
                 action.notes),
            )

    def update_action_status(self, action_id: str, status: ActionStatus, **fields: Any) -> None:
        sets = ["status=?"]
        params: List[Any] = [status.value if isinstance(status, ActionStatus) else status]
        if "applied_at" in fields and fields["applied_at"] is not None:
            sets.append("applied_at=?")
            params.append(fields["applied_at"].isoformat() if hasattr(fields["applied_at"], "isoformat") else fields["applied_at"])
        if "reverted_at" in fields and fields["reverted_at"] is not None:
            sets.append("reverted_at=?")
            params.append(fields["reverted_at"].isoformat() if hasattr(fields["reverted_at"], "isoformat") else fields["reverted_at"])
        if "notes" in fields:
            sets.append("notes=?")
            params.append(fields["notes"])
        params.append(action_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE actions SET {', '.join(sets)} WHERE id=?", params)

    def list_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM actions ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def list_blocked(self) -> List[Dict[str, Any]]:
        """Return all BLOCK_URL actions (blocked targets), most recent first."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM actions WHERE action_type='block_url' ORDER BY rowid DESC"
            ).fetchall()
            return [dict(r) for r in rows]
