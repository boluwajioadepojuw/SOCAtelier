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


# --- ticket-first -------------------------------------------------------------
def ticket_gate(case):
    """Ticket-first rule: an analyst opens the ticket before triage starts.

    Real service desks do not investigate a detection with no ticket: there is
    nothing to assign, comment on, escalate or close. The console enforces this
    on every triage action, not just visually.
    """
    if not (case or {}).get("osticket_ticket_id"):
        return False, "Create the osTicket ticket first; triage actions unlock once the ticket exists."
    return True, None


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
    """Look an asset up by hostname (case-insensitive, alias-aware).

    Some case documents summarise the host as 'win-soc-lab' while behaviours and
    raw documents say 'WIN-SOC-01'. The inventory lists one canonical host with
    aliases so priority and criticality do not depend on which field was written.
    """
    host = (host or "").lower()
    for asset in assets or []:
        names = [asset.get("host") or ""] + list(asset.get("aliases") or [])
        if any((name or "").lower() == host for name in names):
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
    enriched["priority_proposal"] = proposed_priority(case, assets)
    # Origin for cases created before the provenance marker existed.
    if not enriched.get("data_origin"):
        created = str(case.get("created_at") or "")
        if created.startswith("2026-06"):
            enriched["data_origin"] = "replay"
        elif created:
            enriched["data_origin"] = "live"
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


# --- ticket classification (NOC/SOC operator workflow) -----------------------
TICKET_CATEGORIES = {
    "PHISHING": "Phishing / email",
    "MALWARE": "Malware / endpoint",
    "PERSISTENCE": "Persistence",
    "CREDENTIAL_ACCESS": "Credential access",
    "LATERAL_MOVEMENT": "Lateral movement",
    "RECON": "Scan / reconnaissance",
    "IDENTITY": "Identity / logon",
    "AVAILABILITY": "Availability / service",
    "POLICY": "Policy / user request",
    "OTHER": "Other",
}

IMPACT_LEVELS = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
URGENCY_LEVELS = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

# impact x urgency -> priority + response target (minutes)
PRIORITY_MATRIX = (
    (9, "P1", 15),
    (6, "P2", 60),
    (3, "P3", 240),
    (0, "P4", 480),
)


def compute_priority(impact, urgency):
    """Return {priority, score, response_target_minutes} or None if invalid."""
    i = IMPACT_LEVELS.get((impact or "").upper())
    u = URGENCY_LEVELS.get((urgency or "").upper())
    if not i or not u:
        return None
    score = i * u
    for threshold, code, target in PRIORITY_MATRIX:
        if score >= threshold:
            return {"priority": code, "score": score,
                    "response_target_minutes": target}
    return None


SEVERITY_TO_URGENCY = {
    "CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
}
CRITICALITY_TO_IMPACT = {
    "critical": "HIGH", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "unknown": "LOW",
}


def proposed_priority(case, assets=None):
    """Priority the process proposes before the analyst classifies the ticket.

    impact comes from asset criticality, urgency from detection severity.
    The analyst confirms or changes this during ticket classification.
    """
    case = case or {}
    grouped = case.get("grouped_by") or {}
    host = ((case.get("asset") or {}).get("host")
            or grouped.get("shared_host") or grouped.get("host") or "")
    asset = asset_for_host(assets or [], host) if host else {}
    criticality = (case.get("asset_criticality")
                   or asset.get("criticality") or "unknown").lower()
    severity = str(case.get("highest_severity") or case.get("severity") or "").upper()
    impact = CRITICALITY_TO_IMPACT.get(criticality, "LOW")
    urgency = SEVERITY_TO_URGENCY.get(severity, "MEDIUM")
    result = compute_priority(impact, urgency) or {
        "priority": None, "score": None, "response_target_minutes": None}
    result.update({
        "impact_basis": impact,
        "urgency_basis": urgency,
        "asset_criticality": criticality,
    })
    return result


def validate_classification(category, impact, urgency):
    """Return (ok, problems). Classification is required before a ticket is opened."""
    problems = []
    if (category or "").upper() not in TICKET_CATEGORIES:
        problems.append("category must be one of: " + ", ".join(TICKET_CATEGORIES))
    if (impact or "").upper() not in IMPACT_LEVELS:
        problems.append("impact must be one of: " + ", ".join(IMPACT_LEVELS))
    if (urgency or "").upper() not in URGENCY_LEVELS:
        problems.append("urgency must be one of: " + ", ".join(URGENCY_LEVELS))
    return (len(problems) == 0, problems)


# --- playbook resolution (procedure link per alert type) ---------------------
PLAYBOOKS = {
    "01": {"id": "01", "title": "Phishing email", "file": "01-phishing-email.md"},
    "02": {"id": "02", "title": "Suspicious PowerShell", "file": "02-suspicious-powershell.md"},
    "03": {"id": "03", "title": "Persistence", "file": "03-persistence.md"},
    "04": {"id": "04", "title": "Credential access", "file": "04-credential-access.md"},
    "05": {"id": "05", "title": "Many failed logins", "file": "05-many-failed-logins.md"},
    "06": {"id": "06", "title": "File dropped / executed", "file": "06-file-dropped.md"},
    "07": {"id": "07", "title": "Lateral movement", "file": "07-lateral-movement.md"},
    "08": {"id": "08", "title": "Network scan / recon", "file": "08-network-scan.md"},
    "00": {"id": "00", "title": "Triage method", "file": "TRIAGE_METHOD.md"},
}

_PLAYBOOK_KEYWORDS = (
    ("01", ("phish", "email", "spear", "bec", "vishing")),
    ("02", ("powershell", "encoded", "download_cradle", "iex", "base64_in_cmdline",
            "wscript", "mshta", "certutil", "regsvr32", "rundll32", "msbuild", "installutil")),
    ("03", ("persist", "runkey", "run_key", "schtasks", "at_job", "service_creation",
            "startup", "cron", "systemd", "authorized_keys", "shell_config", "registry_run")),
    ("04", ("lsass", "mimikatz", "sam_hive", "shadow", "ssh_key", "credential",
            "history_dump", "ptrace", "mimipenguin")),
    ("05", ("brute", "failed_login", "ssh_attempt", "sudo_failure", "spray", "logon_failure")),
    ("06", ("dropped", "exe_dropped", "binary_dropped", "file_drop", "temp")),
    ("07", ("lateral", "psexec", "rdp", "smb", "winrs", "psremoting")),
    ("08", ("scan", "ping_sweep", "nmap", "port_probe", "port_scan", "recon")),
)


def playbook_for(profile_name, description=""):
    """Resolve the procedure for an alert type. Falls back to the triage method."""
    text = ((profile_name or "") + " " + (description or "")).lower()
    for book_id, keywords in _PLAYBOOK_KEYWORDS:
        if any(k in text for k in keywords):
            return PLAYBOOKS[book_id]
    return PLAYBOOKS["00"]


# --- shift handover ----------------------------------------------------------
SHIFT_SEGMENTS = ("07-15", "15-23", "23-07")


def current_shift_segment(when=None):
    """Shift segment covering now: 07-15, 15-23, or 23-07 (crosses midnight)."""
    from datetime import datetime
    now = when or datetime.now()
    hour = now.hour
    if 7 <= hour < 15:
        return "07-15"
    if 15 <= hour < 23:
        return "15-23"
    return "23-07"


def shift_id_for(segment, when=None):
    """Stable shift id, e.g. 2026-11-27T23-07."""
    from datetime import datetime, timezone
    now = when or datetime.now(timezone.utc)
    return f"{now.date().isoformat()}_{segment or 'unknown'}"


def build_handover(segment, analyst, note, cases):
    """Return the handover document: snapshot + the analyst's note."""
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    open_cases, escalated, closed = [], 0, 0
    for case in cases:
        status = (case.get("status") or "OPEN").upper()
        if status == "ESCALATED":
            escalated += 1
        if status == "CLOSED":
            closed += 1
        if status in ("OPEN", "INVESTIGATING", "ESCALATED"):
            open_cases.append({
                "case_id": case.get("case_id"),
                "status": status,
                "assignee": case.get("assignee"),
                "priority": case.get("priority"),
                "priority_score": case.get("priority_score"),
                "criticality": (case.get("asset") or {}).get("criticality"),
            })
    return {
        "shift_id": shift_id_for(segment, now),
        "segment": segment if segment in SHIFT_SEGMENTS else "unknown",
        "analyst": analyst,
        "note": (note or "").strip(),
        "saved_at": now.isoformat().replace("+00:00", "Z"),
        "snapshot": {
            "open_cases": open_cases,
            "open_count": len(open_cases),
            "escalated_count": escalated,
            "closed_count": closed,
        },
    }
