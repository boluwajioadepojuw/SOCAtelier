"""
case_workflow.py — the L1 case lifecycle (pure functions, no Elasticsearch).

A SOC L1 queue is: intake -> assign -> investigate -> decide -> escalate or
close. Lynx used to record detections only; this module adds the decision
layer, so the console can answer the two questions an interviewer asks:
"what did you decide?" and "what did you hand to tier 2?".

Deliberately dependency-free (no ES, no FastAPI) so the lifecycle rules are
unit-testable without a cluster.
"""

# L1 case lifecycle -----------------------------------------------------------
CASE_STATUSES = ("OPEN", "INVESTIGATING", "ESCALATED", "CLOSED")

ALLOWED_TRANSITIONS = {
    "OPEN":         ("INVESTIGATING", "ESCALATED", "CLOSED"),
    "INVESTIGATING": ("ESCALATED", "CLOSED"),
    "ESCALATED":    ("CLOSED",),
    "CLOSED":       (),
}

# Why a case was closed. Every closure needs one of these plus a written note:
# an L1 who closes alerts without a reason is the definition of a bad L1.
CLOSURE_OUTCOMES = {
    "FALSE_POSITIVE":       "Detection fired on legitimate activity; rule needs tuning",
    "BENIGN_ACTIVITY":      "Real activity, correctly detected, but authorized/expected",
    "TRUE_POSITIVE":        "Confirmed malicious; handled or escalated",
    "DUPLICATE":            "Same root cause as another case already handled",
    "INSUFFICIENT_EVIDENCE": "Cannot decide from available telemetry; documented",
}
MIN_CLOSURE_NOTE_CHARS = 20

ESCALATION_REQUIRED_FIELDS = ("summary", "findings", "ruled_out", "evidence")

ASSET_CRITICALITY_WEIGHT = {
    "critical": 1.0,
    "high":     0.75,
    "medium":   0.5,
    "low":      0.25,
}

# Same thresholds the investigation header already uses for its recommendation.
RISK_BANDS = (("high", 15000), ("medium", 3000))


# --- transitions -------------------------------------------------------------
def validate_transition(current, new):
    """Return (ok, error). A closed case cannot be reopened silently."""
    current = (current or "OPEN").upper()
    new = (new or "").upper()
    if new not in CASE_STATUSES:
        return False, f"Unknown status '{new}'. Valid: {', '.join(CASE_STATUSES)}"
    if current not in ALLOWED_TRANSITIONS:
        return False, f"Unknown current status '{current}'"
    if new == current:
        return False, f"Case is already {current}"
    if new not in ALLOWED_TRANSITIONS[current]:
        return False, f"Illegal transition {current} -> {new}"
    return True, None


def validate_closure(outcome, note):
    """Return (ok, error). Closing requires an outcome and a real reason."""
    outcome = (outcome or "").upper()
    if outcome not in CLOSURE_OUTCOMES:
        return False, f"Closure outcome required. Valid: {', '.join(CLOSURE_OUTCOMES)}"
    if len((note or "").strip()) < MIN_CLOSURE_NOTE_CHARS:
        return False, f"Closure note must be at least {MIN_CLOSURE_NOTE_CHARS} characters"
    return True, None


# --- escalation pack ---------------------------------------------------------
def escalation_errors(summary, findings, ruled_out, evidence):
    """Return a list of problems with a tier-2 handoff. Empty list = complete."""
    problems = []
    if len((summary or "").strip()) < 20:
        problems.append("summary must be at least 20 characters")
    if not findings:
        problems.append("findings: at least one observation is required")
    if not ruled_out:
        problems.append("ruled_out: what you excluded matters more than what you suspect")
    if not evidence:
        problems.append("evidence: at least one case/behavior/report reference is required")
    return problems


def build_escalation_pack(case_id, summary, findings, ruled_out, evidence, actor="analyst"):
    """Return (pack, problems). Pack is what tier 2 receives."""
    problems = escalation_errors(summary, findings, ruled_out, evidence)
    pack = {
        "case_id":   case_id,
        "summary":   (summary or "").strip(),
        "findings":  [f for f in (findings or []) if str(f).strip()],
        "ruled_out": [r for r in (ruled_out or []) if str(r).strip()],
        "evidence":  [e for e in (evidence or []) if str(e).strip()],
        "escalated_by": actor,
    }
    return pack, problems


# --- assets and prioritisation ----------------------------------------------
def asset_for_host(assets, host):
    """Look an asset up by hostname (case-insensitive). Unknown host = low trust."""
    host = (host or "").lower()
    for asset in assets or []:
        if (asset.get("host") or "").lower() == host:
            return dict(asset)
    return {"host": host or "unknown", "criticality": "unknown",
            "owner": "unknown", "matrix_note": "host not in asset inventory"}


def risk_band(risk_score):
    score = float(risk_score or 0)
    for band, threshold in RISK_BANDS:
        if score >= threshold:
            return band
    return "low"


def effective_priority(risk_score, criticality):
    """Business-aware priority: detection risk x asset criticality.

    Deliberately does NOT touch the stored risk_score (which stays a detector
    property); it only adds the context an L1 uses to order the queue.
    """
    band = risk_band(risk_score)
    band_weight = {"high": 1.0, "medium": 0.6, "low": 0.3}[band]
    weight = ASSET_CRITICALITY_WEIGHT.get((criticality or "unknown").lower(), 0.25)
    return {
        "priority_score": round(100 * band_weight * weight, 1),
        "risk_band": band,
        "asset_criticality": (criticality or "unknown").lower(),
    }


def case_context(case, assets):
    """Return the case dict enriched for the queue (asset + priority)."""
    enriched = dict(case)
    host = ((case.get("grouped_by") or {}).get("shared_host")
            or (case.get("grouped_by") or {}).get("host") or "")
    asset = asset_for_host(assets, host)
    enriched.update(effective_priority(case.get("risk_score"), asset.get("criticality")))
    enriched["asset"] = asset
    enriched.setdefault("assignee", None)
    enriched.setdefault("closure_outcome", None)
    enriched.setdefault("closure_note", None)
    return enriched


def action_for_status(status, outcome=None):
    """Map a lifecycle change to the action name used in the audit trail."""
    status = (status or "").upper()
    if status == "ESCALATED":
        return "ESCALATE"
    if status == "CLOSED":
        return {
            "FALSE_POSITIVE": "FALSE_POSITIVE",
            "TRUE_POSITIVE": "CONFIRMED_MALICIOUS",
        }.get((outcome or "").upper(), "RESOLVED")
    if status == "INVESTIGATING":
        return "INVESTIGATE"
    return "NOTE"


def load_assets(path):
    """Load the lab asset inventory. Missing file = empty inventory, not an error."""
    import json
    import os
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh).get("assets", [])
    except (OSError, ValueError):
        return []
