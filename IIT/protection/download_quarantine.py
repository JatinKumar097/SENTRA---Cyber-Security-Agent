"""Reversible download quarantine (move, never delete/execute)."""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Optional


class Quarantine:
    def __init__(self, quarantine_dir: str):
        self.root = Path(quarantine_dir)
        self.root.mkdir(parents=True, exist_ok=True)

    def quarantine(self, src_path: str) -> Optional[Path]:
        src = Path(src_path)
        if not src.exists() or not src.is_file():
            return None
        dest = self.root / src.name
        # avoid overwrite
        i = 1
        while dest.exists():
            dest = self.root / f"{src.stem}_{i}{src.suffix}"
            i += 1
        try:
            shutil.move(str(src), str(dest))
            return dest
        except OSError:
            return None

    def restore(self, quarantined_path: str, original_dir: str) -> Optional[Path]:
        q = Path(quarantined_path)
        if not q.exists():
            return None
        dest = Path(original_dir) / q.name
        i = 1
        while dest.exists():
            dest = Path(original_dir) / f"{q.stem}_{i}{q.suffix}"
            i += 1
        try:
            shutil.move(str(q), str(dest))
            return dest
        except OSError:
            return None
