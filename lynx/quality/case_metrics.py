"""Shared case metrics used by the grouper, the importer and the reconciler.

The behaviour records are the source of truth. Keeping this in one place means
the import path and the data-quality path cannot drift apart again.
"""

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_WEIGHT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
DEFAULT_PRIORITY_SCORE = 50.0


def compute_aggregate(behaviors):
    """Return the case fields derived from a list of behaviours."""
    severities = [
        str(behavior.get("severity") or "MEDIUM").upper()
        for behavior in behaviors
    ]
    highest = max(
        severities,
        key=lambda severity: SEVERITY_ORDER.get(severity, 0),
        default="MEDIUM",
    )
    base_score = sum(
        float(
            behavior.get("priority_score")
            if behavior.get("priority_score") is not None
            else DEFAULT_PRIORITY_SCORE
        )
        for behavior in behaviors
    )
    return {
        "highest_severity": highest,
        "risk_score": round(base_score * SEVERITY_WEIGHT.get(highest, 1), 1),
        "behavior_count": len(behaviors),
    }
