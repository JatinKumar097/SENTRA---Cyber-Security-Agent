# SENTRA AUTONOMOUS — Architecture & Roadmap

## 1. Environment Inspection Summary

| Component | Status |
|---|---|
| OS | Windows (host) |
| Python | 3.14.8 (`pythoncore-3.14-64`) |
| pip | 26.2.1 (no packages installed) |
| Node.js | 24.20.0 |
| npm | 11.19.0 |
| Google Chrome | 159.0.8154.113 installed |
| VS Code | installed |
| Git | **not installed** (no version control available yet) |
| Project dir `C:\Users\Admin\Desktop\IIT` | empty |

Notes:
- No Python dependencies are installed yet — a virtualenv will be created in the project.
- Git is unavailable; recommend installing Git for Windows before implementation, or use a local versioning strategy.
- Python 3.14 is very new; some ML libs (scikit-learn, PySide6) may require wheels that lag. Verify compatibility during Phase 0.

---

## 2. Design Principles (from spec)

1. **Privacy-first**: all analysis local; no telemetry; no cloud calls except opt-in threat-intel lookups.
2. **No continuous screenshots**.
3. **Never execute suspicious files**; never auto-terminate arbitrary processes.
4. **Reversible protective actions** only (hosts-file block, browser block, DNS sinkhole — all undoable).
5. **Confirmed threat ≠ model prediction**: every verdict carries a `verdict_source` ∈ {`confirmed_intel`, `heuristic`, `ml_prediction`, `user_override`} and an action policy per source.

---

## 3. Modular Architecture

```
SENTRA/
├── core/                       # shared kernel
│   ├── event_bus.py            # pub/sub between modules
│   ├── models.py               # dataclasses: SecurityEvent, ThreatVerdict, Action
│   ├── storage.py              # SQLite access layer (events, verdicts, actions)
│   ├── config.py               # settings, privacy toggles
│   └── logging.py
├── ingest/                     # event producers (no analysis)
│   ├── browser_bridge.py       # FastAPI receiver for Chrome ext messages
│   ├── download_watcher.py     # filesystem watch on Downloads
│   ├── network_monitor.py      # passive connection enumeration (psutil)
│   └── system_events.py        # Windows event log / process start (read-only)
├── analysis/                   # detection & investigation
│   ├── url_reputation.py       # heuristic + intel lookup
│   ├── ml_classifier.py        # scikit-learn model (URL/domain features)
│   ├── download_scanner.py     # static file metadata / hash checks (no execution)
│   ├── network_analyzer.py     # anomaly scoring
│   └── verdict_engine.py       # fuses signals → ThreatVerdict with source tag
├── protection/                 # reversible actions
│   ├── url_blocker.py          # Chrome ext messaging + hosts/DNS sinkhole
│   ├── download_quarantine.py  # move to quarantine folder (reversible)
│   ├── network_isolate.py      # firewall rule (reversible, confirmed-only)
│   └── action_policy.py        # maps verdict → allowed action + confirmation gate
├── ui/                         # PySide6 floating desktop
│   ├── main_window.py
│   ├── tray.py
│   ├── event_feed.py
│   └── confirm_dialog.py
├── api/                        # FastAPI local server (localhost only)
│   ├── server.py
│   ├── routes_events.py
│   ├── routes_verdicts.py
│   └── routes_actions.py
├── extension/                  # Chrome MV3
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   └── popup.html
├── data/
│   ├── sentra.db               # SQLite
│   ├── models/                 # trained .joblib
│   └── quarantine/
├── tests/
└── requirements.txt
```

### Module responsibilities & data flow

```
Chrome Ext / OS / FS  →  ingest/*  →  Event (SQLite events)
                                          ↓
                              analysis/verdict_engine  →  ThreatVerdict (SQLite verdicts)
                                          ↓
                              protection/action_policy  →  Action (SQLite actions)
                                          ↓ (if uncertain/disruptive)
                              ui/confirm_dialog  →  user decision  →  action execute/abort
                                          ↓
                              ui/event_feed (live)
```

### Key interfaces

- `SecurityEvent`: `{id, ts, source, kind, payload, severity?}`
- `ThreatVerdict`: `{event_id, score, verdict (clean/suspicious/malicious), source (confirmed_intel|heuristic|ml_prediction|user_override), evidence[], ts}`
- `Action`: `{id, verdict_id, type, target, reversible, status, applied_at, reverted_at}`

### Action policy matrix

| Verdict source | Auto-block URL | Quarantine download | Network isolate | Process terminate |
|---|---|---|---|---|
| confirmed_intel | yes | yes | yes (reversible) | **never** |
| heuristic | no (prompt) | prompt | prompt | never |
| ml_prediction | no (prompt if high) | prompt | prompt | never |
| user_override | per user | per user | per user | never |

Process termination is **permanently disabled** (spec rule 4).

---

## 4. Required Dependencies

### Python
- `fastapi`, `uvicorn[standard]` — local API
- `pyside6` — floating UI
- `scikit-learn`, `joblib`, `numpy`, `pandas` — ML
- `sqlalchemy` (or stdlib sqlite3) — storage
- `psutil` — passive network/process enumeration
- `watchdog` — filesystem watch
- `pydantic` — schemas
- `httpx` — threat-intel lookups (opt-in)
- `python-dotenv` — config
- `pywin32` — Windows integration (optional, phase later)
- `pytest`, `ruff`, `mypy` — dev

### Node/Extension
- Chrome MV3 (no build step initially; plain JS). Optional later: Vite for bundling.

### System
- Git for Windows (recommended)
- Chrome (present)

---

## 5. Development Roadmap

**Phase 0 — Environment & scaffold (now)**
- Create venv, install deps, verify PySide6/ sklearn import on Py3.14.
- Install Git for Windows.
- Scaffold empty module tree + tests.

**Phase 1 — Core & storage**
- event_bus, models, SQLite schema, config, logging.
- Unit tests for storage.

**Phase 2 — Ingest (browser bridge first)**
- FastAPI server + Chrome ext posting URL/navigation/download events.
- download_watcher, network_monitor (passive).

**Phase 3 — Analysis**
- Heuristic URL reputation, ML classifier (train on local dataset), verdict engine with source tagging.

**Phase 4 — Protection**
- Reversible URL block (ext + hosts sinkhole), quarantine folder, action policy + confirmation gate.

**Phase 5 — UI**
- PySide6 floating window, tray, live event feed, confirm dialog.

**Phase 6 — Integration & hardening**
- End-to-end tests, privacy audit, reversibility tests, packaging (PyInstaller).

**Phase 7 — Optional enhancements**
- Threat-intel opt-in, model retraining UI, signed updates.

---

## 6. Open Questions for Approval

1. Use stdlib `sqlite3` or SQLAlchemy?
2. ML model: ship a pre-trained baseline or train locally from a bundled dataset?
3. Threat-intel: offline-only by default, or opt-in remote lookups?
4. Packaging target: portable folder vs installer?
5. Confirm before I scaffold the empty tree and create venv?

Awaiting your approval to proceed to Phase 0.
