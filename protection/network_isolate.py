"""Network isolation helper (reversible firewall rule placeholder)."""
from __future__ import annotations

# We intentionally do NOT auto-apply firewall rules here.
# This module only exposes a guarded interface that the UI/confirmation
# layer must invoke explicitly. Actual netsh/PowerShell calls live behind
# a confirmation gate in the UI layer (Phase 5).

def describe_action(target: str) -> str:
    return f"Would add a reversible Windows Firewall block rule for: {target}"


def is_available() -> bool:
    import platform
    return platform.system() == "Windows"
