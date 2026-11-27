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


def ticket_payload(case_id, case):
    """Build the osTicket API payload from a Lynx case document."""
    title = case.get("title") or f"Lynx case {case_id}"
    tactics = case.get("tactics", [])
    host = case.get("host") or case.get("grouped_by", {}).get("host", "unknown")

    body = (
        f"Lynx case {case_id}\n"
        f"Severity: {case.get('highest_severity', 'MEDIUM')}\n"
        f"Host: {host}\n"
        f"Tactics: {', '.join(tactics) if tactics else 'n/a'}\n"
        f"Blast radius: {case.get('blast_radius')}\n\n"
        f"Behaviors: {case.get('behavior_count', len(case.get('behavior_ids', [])))}\n"
        f"Risk score: {case.get('risk_score')}\n\n"
        f"Full case: {ES_URL}/lynx-cases/_doc/{case_id}"
    )

    return {
        "alert": "1",  # osTicket API: HTTP API tickets are marked as alerts
        "autorespond": "0",
        "source": "API",
        "name": title,
        "email": "soc@example.com",
        "subject": f"[Lynx {case.get('highest_severity', 'MED')}] {title}",
        "phone": "",
        "message": body,
        "dept_id": OSTICKET_DEPT_ID,
        "priority_id": OSTICKET_PRIORITY_ID,
        "topic_id": OSTICKET_TOPIC_ID,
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
    ticket_id = export_case(doc_id or case_id, case)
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
