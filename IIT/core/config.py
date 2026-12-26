"""Configuration for SENTRA Autonomous."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


@dataclass
class Config:
    db_path: str = field(default_factory=lambda: os.getenv("SENTRA_DB_PATH", "data/sentra.db"))
    api_host: str = field(default_factory=lambda: os.getenv("SENTRA_API_HOST", "127.0.0.1"))
    api_port: int = field(default_factory=lambda: int(os.getenv("SENTRA_API_PORT", "8765")))
    quarantine_dir: str = field(default_factory=lambda: os.getenv("SENTRA_QUARANTINE_DIR", "data/quarantine"))
    models_dir: str = field(default_factory=lambda: os.getenv("SENTRA_MODELS_DIR", "data/models"))
    # Privacy toggles
    allow_remote_threat_intel: bool = field(
        default_factory=lambda: os.getenv("SENTRA_ALLOW_REMOTE_INTEL", "false").lower() == "true"
    )
    log_level: str = field(default_factory=lambda: os.getenv("SENTRA_LOG_LEVEL", "INFO"))

    def ensure_dirs(self) -> None:
        Path(self.quarantine_dir).mkdir(parents=True, exist_ok=True)
        Path(self.models_dir).mkdir(parents=True, exist_ok=True)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
