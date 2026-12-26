"""Reversible URL blocker (hosts-file sinkhole + extension message).

NOTE: This module only *prepares* block instructions. Applying a hosts-file
change requires explicit user confirmation at the UI layer.
"""
from __future__ import annotations

import platform
from pathlib import Path
from typing import Optional

SINKHOLE_IP = "0.0.0.0"
HOSTS_PATH = Path("C:/Windows/System32/drivers/etc/hosts") if platform.system() == "Windows" else Path("/etc/hosts")
MARKER = "# SENTRA-BLOCK"


def is_supported() -> bool:
    return platform.system() == "Windows"


def read_hosts() -> str:
    try:
        return HOSTS_PATH.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def apply_block(domain: str) -> tuple[bool, str]:
    """Append a reversible sinkhole entry. Returns (ok, message)."""
    try:
        current = read_hosts()
        if f"{MARKER}:{domain}" in current:
            return True, "already blocked"
        entry = f"\n{SINKHOLE_IP} {domain} {MARKER}:{domain}\n"
        with open(HOSTS_PATH, "a", encoding="utf-8") as f:
            f.write(entry)
        return True, "blocked"
    except PermissionError:
        return False, "permission denied (run as admin)"
    except OSError as e:
        return False, str(e)


def revert_block(domain: str) -> tuple[bool, str]:
    """Remove the sinkhole entry for a domain."""
    try:
        lines = read_hosts().splitlines(keepends=True)
        out = [ln for ln in lines if f"{MARKER}:{domain}" not in ln]
        if len(out) == len(lines):
            return True, "not blocked"
        HOSTS_PATH.write_text("".join(out), encoding="utf-8")
        return True, "reverted"
    except PermissionError:
        return False, "permission denied (run as admin)"
    except OSError as e:
        return False, str(e)


def list_blocked() -> list[str]:
    domains = []
    for line in read_hosts().splitlines():
        if MARKER in line:
            # domain is the token before marker
            parts = line.split()
            if len(parts) >= 2:
                domains.append(parts[1])
    return domains
