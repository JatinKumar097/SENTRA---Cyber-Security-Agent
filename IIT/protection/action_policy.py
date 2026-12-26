"""Action policy: maps verdict → allowed actions + confirmation gate."""
from __future__ import annotations

from core.models import Action, ActionType, ActionStatus, ThreatVerdict, VerdictLabel, VerdictSource


# Action policy matrix (from architecture)
POLICY = {
    # source: {label: [allowed auto actions]}
    VerdictSource.CONFIRMED_INTEL: {
        VerdictLabel.MALICIOUS: [ActionType.BLOCK_URL, ActionType.QUARANTINE_DOWNLOAD, ActionType.ISOLATE_NETWORK],
    },
    VerdictSource.HEURISTIC: {
        VerdictLabel.MALICIOUS: [],   # prompt
        VerdictLabel.SUSPICIOUS: [],
    },
    VerdictSource.ML_PREDICTION: {
        VerdictLabel.MALICIOUS: [],
        VerdictLabel.SUSPICIOUS: [],
    },
    VerdictSource.USER_OVERRIDE: {},
}


def requires_confirmation(verdict: ThreatVerdict, action_type: ActionType) -> bool:
    """Whether an action needs explicit user confirmation before applying."""
    allowed_auto = POLICY.get(verdict.source, {}).get(verdict.label, [])
    if action_type in allowed_auto:
        return False
    return True  # everything else requires confirmation


def allowed_action_types(verdict: ThreatVerdict) -> list[ActionType]:
    if verdict.label == VerdictLabel.CLEAN:
        return [ActionType.ALERT_ONLY]
    if verdict.source == VerdictSource.CONFIRMED_INTEL and verdict.label == VerdictLabel.MALICIOUS:
        return [ActionType.BLOCK_URL, ActionType.QUARANTINE_DOWNLOAD, ActionType.ISOLATE_NETWORK, ActionType.ALERT_ONLY]
    return [ActionType.ALERT_ONLY]


def build_actions(verdict: ThreatVerdict, target: str) -> list[Action]:
    actions = []
    for at in allowed_action_types(verdict):
        if at == ActionType.ALERT_ONLY:
            continue
        actions.append(Action(verdict_id=verdict.id, action_type=at, target=target))
    if not actions:
        actions.append(Action(verdict_id=verdict.id, action_type=ActionType.ALERT_ONLY, target=target, reversible=True))
    return actions
