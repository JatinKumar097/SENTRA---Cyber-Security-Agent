"""Passive network connection enumeration (read-only)."""
from __future__ import annotations

from typing import List, Dict

import psutil


def snapshot_connections() -> List[Dict]:
    out = []
    try:
        for c in psutil.net_connections(kind="inet"):
            out.append({
                "fd": c.fd,
                "family": str(c.family),
                "type": str(c.type),
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
                "status": c.status,
                "pid": c.pid,
            })
    except (psutil.AccessDenied, PermissionError):
        pass
    return out


def process_name(pid: int | None) -> str | None:
    if pid is None:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None
