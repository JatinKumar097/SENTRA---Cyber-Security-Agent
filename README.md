# SENTRA Autonomous — AI Cybersecurity Guardian for Windows

SENTRA Autonomous is an offline-first, local AI cybersecurity guardian designed for Windows. It provides continuous background monitoring, real-time threat intelligence, automated URL/scam blocking, and a floating desktop interface.

---

## Key Features

1. **Autonomous Scam & Phishing Detection**: Automatically detects and blocks scam/phishing URLs, suspicious TLDs, and brand impersonation in real-time.
2. **Visual & Audio Alerts**: Instantly turns the SENTRA desktop window red and plays a warning chime when a scam is detected.
3. **Floating Desktop UI**: Built with PySide6 — sleek, draggable, dark-mode, always-on-top floating guardian window.
4. **Chrome Extension (Manifest V3)**: Real-time browser navigation monitoring, download inspection, and automatic tab redirection for blocked threats.
5. **Local-First Privacy**: 100% offline-first processing. No screenshots, no keystroke logging, no data exfiltration.
6. **Reversible Protective Actions**: Hosts-file sinkhole blocking and download quarantine with full undo/review capability.
7. **Local Event History**: SQLite-backed audit trail showing exact event timestamps, URLs, sources, and threat verdicts.

---

## Tech Stack

- **Core & API**: Python 3.14, FastAPI, Uvicorn, Pydantic, Watchdog, Psutil
- **UI**: PySide6 (Qt for Python)
- **Machine Learning**: scikit-learn (RandomForestClassifier with heuristic fallback)
- **Database**: SQLite
- **Browser Extension**: JavaScript (Manifest V3, `declarativeNetRequest`, `webNavigation`)

---

## Project Structure

```text
IIT/
├── api/                    # FastAPI server & route handlers
├── analysis/               # Heuristic scoring, ML classifier, & verdict engine
├── core/                   # Models, SQLite storage, event bus, config
├── extension/              # Chrome Extension (MV3 background worker, popup, blocked page)
├── protection/             # Action policy, hosts blocker, quarantine
├── tests/                  # Pytest test suite (18+ comprehensive tests)
├── ui/                     # PySide6 floating window UI
├── main.py                 # Unified launcher (API bridge + PySide6 UI)
├── build.ps1               # PyInstaller standalone .exe build script
└── requirements.txt        # Python dependencies
```

---

## How to Run

### 1. Prerequisites
- Python 3.10+ installed
- Google Chrome browser

### 2. Setup Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Run the Application
```powershell
python main.py
```

### 4. Install the Chrome Extension
1. Open Chrome and go to `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `extension` folder inside this project directory (`IIT/extension`)

---

## Testing & Verification
Run the test suite using pytest:
```powershell
.venv\Scripts\pytest
```

---

## License
MIT License
