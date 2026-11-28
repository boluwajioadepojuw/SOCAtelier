"""
osticket_bridge.py - the osTicket link for Lynx cases. 100% HUMAN by design.

Design decision (27/11/2026): nothing here moves on its own.
  * A ticket is created only when an analyst asks for one specific case
    (POST /api/cases/<case_id>/ticket in the console, or export_single below).
    There is no bulk export path and no --auto flag.
  * A Lynx case status is changed only by an analyst action in the console.
    Closed osTicket tickets are REPORTED as candidates for the analyst to close;
    the bridge never mutates a case status itself.

Why: an L1 owns the queue. A tool that opens and closes tickets decides on the
analyst's behalf, and the analyst learns nothing and can defend nothing.

Environment:
  OSTICKET_URL, OSTICKET_API_KEY, OSTICKET_DEPT_ID, OSTICKET_PRIORITY_ID,
  OSTICKET_TOPIC_ID, ES_URL, ES_USER, ES_PASS

Usage:
  python -m osticket_bridge        # read-only: list candidates + closed tickets
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import requests
from elasticsearch import Elasticsearch

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

OSTICKET_URL = os.environ.get("OSTICKET_URL", "").rstrip("/")
OSTICKET_API_KEY = os.environ.get("OSTICKET_API_KEY", "")
# osTicket 1.17 serves the JSON API at /api/tickets.json. Do not use the
# /api/http.php path: it answers 400 "URL not supported" on this build.
OSTICKET_API_PATH = os.environ.get("OSTICKET_API_PATH", "/api/tickets.json")
OSTICKET_DEPT_ID = os.environ.get("OSTICKET_DEPT_ID", "1")
OSTICKET_PRIORITY_ID = os.environ.get("OSTICKET_PRIORITY_ID", "2")
OSTICKET_TOPIC_ID = os.environ.get("OSTICKET_TOPIC_ID", "1")

CASES_INDEX = "lynx-cases"

es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS))


def _configured():
    return bool(OSTICKET_URL and OSTICKET_API_KEY)


def find_case(case_id):
    """Return (es_doc_id, case_source) for a case_id, or (None, None)."""
    resp = es.search(index=CASES_INDEX, body={
        "size": 1, "query": {"term": {"case_id.keyword": case_id}}})
    hits = resp["hits"]["hits"]
    if not hits:
        return None, None
    return hits[0]["_id"], hits[0]["_source"]


def open_cases_without_ticket(limit=20):
    """Cases a human could choose to ticket. Read-only."""
    query = {
        "query": {
            "bool": {
                "must": [{"term": {"status.keyword": "OPEN"}}],
                "must_not": [{"exists": {"field": "osticket_ticket_id"}}],
            }
        },
        "size": limit,
        "sort": [{"created_at": "asc"}],
    }
    resp = es.search(index=CASES_INDEX, body=query)
    return [(h["_id"], h["_source"]) for h in resp["hits"]["hits"]]


REQUESTER_NAME = "Lynx Detection"
REQUESTER_EMAIL = "detections@lynxsoc.local"
# Each priority has its own osTicket help topic, because the help topic is what
# carries the SLA. Department and SLA are not free API fields.
PRIORITY_TOPIC_MAP = {
    "P1": {"topic": 18, "priority": 4},  # Security alert triage P1 -> P1 SLA 1h
    "P2": {"topic": 19, "priority": 3},  # Security alert triage P2 -> P2 SLA 4h
    "P3": {"topic": 20, "priority": 2},  # Security alert triage P3 -> P3 SLA 8h
    "P4": {"topic": 21, "priority": 1},  # Security alert triage P4 -> P4 SLA 24h
}
SEVERITY_TO_PRIORITY = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3", "LOW": "P4"}
TACTIC_TITLES = [
    ("PERSISTENCE", "Persistence activity detected"),
    ("CREDENTIAL_ACCESS", "Possible credential access"),
    ("COLLECTION", "Suspicious collection activity"),
    ("DISCOVERY", "Reconnaissance and command activity"),
    ("EXECUTION", "Suspicious script execution"),
]


def _case_host(case):
    asset = case.get("asset") or {}
    grouped = case.get("grouped_by") or {}
    return asset.get("host") or grouped.get("shared_host") or case.get("host") or "unknown host"


def _ticket_subject(case, case_id):
    tactics = [str(t).upper() for t in (case.get("tactics_seen") or case.get("tactics") or [])]
    what = "Suspicious endpoint activity"
    for tactic, title in TACTIC_TITLES:
        if tactic in tactics:
            what = title
            break
    return f"{what} on {_case_host(case)} ({case_id})"


def _ticket_body(case, case_id):
    asset = case.get("asset") or {}
    grouped = case.get("grouped_by") or {}
    host = _case_host(case)
    tactics = ", ".join(case.get("tactics_seen") or case.get("tactics") or []) or "n/a"
    lines = [
        "Security alert from the Lynx detection pipeline",
        "",
        "Case: " + case_id,
        "Priority: " + _case_priority(case)
        + (" (analyst confirmed)" if str(case.get("priority") or "").upper() in PRIORITY_TOPIC_MAP else " (severity fallback)"),
        "Severity: " + str(case.get("highest_severity") or "n/a"),
        "Risk score: " + str(case.get("risk_score")),
        "Host: " + host + " (criticality " + str(asset.get("criticality") or "n/a") + ")",
        "Detections: " + str(case.get("behavior_count", len(case.get("behavior_ids", [])))) + " behaviours",
        "Tactics: " + tactics,
        "Time window: " + str(grouped.get("time_window") or "n/a"),
        "Current status: " + str(case.get("status") or "OPEN"),
        "",
        "Summary",
        case.get("case_summary") or "Lynx grouped these detections into one investigation.",
        "",
        "Triage steps",
        "1. Confirm the process tree and parent chain of the flagged process.",
        "2. Check the host for persistence artefacts and new services or scheduled tasks.",
        "3. Correlate the same window with network and authentication telemetry.",
        "4. Decide: confirm, contain, or document as a false positive.",
        "",
        "Handling",
        "Tier 1: triage and evidence capture. Escalate to Tier 2 when confirmed.",
        "Tier 2: scope, containment, eradication and recovery.",
        "",
        "Created by an analyst from Lynx; notes are added as the investigation progresses.",
    ]
    if case.get("triage_notes"):
        lines += ["", "Existing analyst notes"]
        for note in case["triage_notes"]:
            lines.append("- " + str(note.get("actor") or "analyst") + ": " + str(note.get("note") or ""))
    return "\n".join(lines)


def _case_priority(case):
    """Use the analyst-confirmed priority if present, else the severity fallback."""
    confirmed = str(case.get("priority") or "").upper()
    if confirmed in PRIORITY_TOPIC_MAP:
        return confirmed
    severity = str(case.get("highest_severity") or "MEDIUM").upper()
    return SEVERITY_TO_PRIORITY.get(severity, "P3")


def ticket_payload(case_id, case):
    """Build a professional osTicket payload from a Lynx case document.

    Accepted osTicket API fields: source, alert, autorespond, topicId,
    priorityId, message, plus the ticket/user form fields (subject, name, email).
    Department and SLA come from the help topic, so they are not sent directly.
    """
    priority_code = _case_priority(case)
    mapping = PRIORITY_TOPIC_MAP[priority_code]
    return {
        "alert": "1",
        "autorespond": "0",
        "source": "API",
        "name": REQUESTER_NAME,
        "email": REQUESTER_EMAIL,
        "subject": _ticket_subject(case, case_id),
        "message": _ticket_body(case, case_id),
        "topicId": mapping["topic"],
        "priorityId": mapping["priority"],
    }


def export_case(case_id, case):
    """POST one case to osTicket; returns the new ticket id or None."""
    if not _configured():
        print("[WARN] OSTICKET_URL / OSTICKET_API_KEY not set; skipping export")
        return None

    headers = {
        "X-API-Key": OSTICKET_API_KEY,
        "Content-Type": "application/json",
    }
    url = f"{OSTICKET_URL}{OSTICKET_API_PATH}"
    resp = requests.post(url, headers=headers,
                         data=json.dumps(ticket_payload(case_id, case)),
                         timeout=15)
    if resp.status_code != 201:
        hint = ""
        if resp.status_code == 401:
            hint = (" -- API key rejected: missing key, or its IP does not match this "
                    "docker network. Run docker/osticket/bootstrap_api_key.sh")
        elif resp.status_code == 400:
            hint = " -- payload rejected: check OSTICKET_DEPT_ID / OSTICKET_TOPIC_ID exist"
        print(f"[FAIL] osTicket returned {resp.status_code} for {case_id}: "
              f"{resp.text[:200]}{hint}")
        return None
    try:
        data = resp.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        ticket_id = data.get("ticket_id")
    else:
        ticket_id = data if data is not None else resp.text.strip()
    print(f"[OK] {case_id} -> osTicket ticket #{ticket_id}")
    return ticket_id


def export_single(case_id):
    """Create a ticket ONLY for this case, on explicit human request.

    Returns (ticket_id, error). This is the only way a ticket is created.
    """
    if not _configured():
        return None, "osTicket not configured (OSTICKET_URL / OSTICKET_API_KEY unset)"
    doc_id, case = find_case(case_id)
    if case is None:
        return None, f"Case {case_id} not found"
    existing = case.get("osticket_ticket_id")
    if existing:
        return existing, None
    # The subject/body must use CASE-xxx, not the internal Elasticsearch doc id.
    ticket_id = export_case(case_id, case)
    if ticket_id is None:
        return None, "osTicket refused the ticket (see bridge output for the HTTP status)"
    mark_exported(doc_id or case_id, ticket_id)
    return ticket_id, None


def mark_exported(case_id, ticket_id):
    """Record the ticket id on the case (the only write this module performs)."""
    es.update(
        index=CASES_INDEX,
        id=case_id,
        doc={"osticket_ticket_id": str(ticket_id),
             "ticket_system": "osticket",
             "osticket_exported_at": datetime.now(timezone.utc).isoformat()},
    )


def closed_ticket_numbers():
    """READ-ONLY: ticket numbers closed upstream, for the analyst to act on.

    osTicket 1.17's JSON API has no ticket-list endpoint, so this reads the
    osTicket database via docker exec. It never changes a Lynx case: closing a
    case is a human decision with an outcome and a written reason.
    """
    import subprocess
    try:
        # osTicket has no status column: status_id joins ost_ticket_status.
        out = subprocess.run(
            ["docker", "exec", "osticket-db-1", "sh", "-c",
             'mariadb -uosticket -p"$MYSQL_PASSWORD" osticket -N -e '
             '"SELECT t.number FROM ost_ticket t JOIN ost_ticket_status s '
             'ON t.status_id = s.id WHERE s.name = \\"closed\\""'],
            capture_output=True, text=True, timeout=30)
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"[WARN] closed-ticket query failed: {exc}")
        return []
    return sorted({line.strip() for line in out.stdout.splitlines() if line.strip()})


def main():
    parser = argparse.ArgumentParser(
        description="Read-only osTicket helper for Lynx. Ticket creation and case "
                    "closure are human actions in the console, never automatic.")
    parser.parse_args()

    if not _configured():
        print("[INFO] OSTICKET_URL / OSTICKET_API_KEY not set; listing local state only")

    cases = open_cases_without_ticket()
    print(f"[READ-ONLY] {len(cases)} OPEN case(s) without a ticket:")
    for cid, case in cases:
        print(f"  - {case.get('case_id', cid)}: "
              f"{case.get('highest_severity', '?')}, "
              f"{case.get('behavior_count', 0)} behaviors")
    print("  To create one: console -> Tickets -> open ticket "
          "(POST /api/cases/<case_id>/ticket). No bulk export exists by design.")

    closed = closed_ticket_numbers()
    if closed:
        print(f"[READ-ONLY] {len(closed)} ticket(s) closed upstream: {', '.join(closed)}")
        print("  Close the matching Lynx cases yourself, with an outcome and a reason:")
        print("  PATCH /api/cases/<case_id>/status {\"status\":\"CLOSED\","
              "\"outcome\":\"...\",\"note\":\"...\"}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
