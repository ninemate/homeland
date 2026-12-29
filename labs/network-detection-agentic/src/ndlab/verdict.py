"""The verdict both agents answer with (PLAN.md, section 5, `Draft`).

Model output is untrusted, so a verdict is either exactly this shape or an error.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

ASSESSMENTS = ("scan", "app_probe", "brute_force", "spoof_suspected", "benign", "unclear")
CONFIDENCES = ("low", "medium", "high")
SUGGESTIONS = ("keep", "escalate_next_tier", "no_action", "needs_human")
MAX_RATIONALE = 280

_ENUMS = {"assessment": ASSESSMENTS, "confidence": CONFIDENCES, "suggestion": SUGGESTIONS}


class VerdictError(ValueError):
    """The model's answer is not a verdict on this alert."""


@dataclass(frozen=True)
class Verdict:
    alert_id: int
    assessment: str
    confidence: str
    suggestion: str
    target_ip: str
    #: For a human to read. Never parsed.
    rationale: str


def parse_verdict(arguments: dict[str, Any], *, alert_id: int, source_ip: str) -> Verdict:
    """Validate the arguments of `final_verdict` for one alert.

    The caller knows which alert it asked about, so `alert_id` and `target_ip` may be left
    out. If the model does name them, they have to be the right ones.
    """
    unknown = sorted(set(arguments) - set(Verdict.__dataclass_fields__))
    if unknown:
        raise VerdictError(f"unknown field(s): {', '.join(unknown)}")
    for field, allowed in _ENUMS.items():
        if arguments.get(field) not in allowed:
            raise VerdictError(f"{field} must be one of: {', '.join(allowed)}")
    rationale = arguments.get("rationale")
    if not isinstance(rationale, str) or len(rationale) > MAX_RATIONALE:
        raise VerdictError(f"rationale must be text of at most {MAX_RATIONALE} characters")
    named_id = arguments.get("alert_id", alert_id)
    if type(named_id) is not int or named_id != alert_id:
        raise VerdictError("alert_id is not the alert that was asked about")
    if arguments.get("target_ip", source_ip) != source_ip:
        raise VerdictError("target_ip is not the source of the alert")
    return Verdict(
        alert_id=alert_id,
        assessment=arguments["assessment"],
        confidence=arguments["confidence"],
        suggestion=arguments["suggestion"],
        target_ip=source_ip,
        rationale=rationale,
    )
