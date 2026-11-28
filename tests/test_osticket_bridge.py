"""Smoke tests: osticket_bridge payload builder (no live ES/osTicket)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lynx" / "bridge_osticket_ticket_automation"))

import osticket_bridge


def test_ticket_payload_shape():
    case = {
        "highest_severity": "HIGH",
        "risk_score": 320.0,
        "behavior_count": 42,
        "case_summary": "Suspicious login burst on web01",
        "tactics_seen": ["PERSISTENCE"],
        "grouped_by": {"shared_host": "web01", "time_window": "10:00-10:10"},
        "asset": {"host": "web01", "criticality": "high"},
    }
    payload = osticket_bridge.ticket_payload("case-99", case)
    assert payload["subject"] == "Persistence activity detected on web01 (case-99)"
    assert payload["name"] == "Lynx Detection"
    assert payload["email"] == "detections@lynxsoc.local"
    assert "Security alert from the Lynx detection pipeline" in payload["message"]
    assert "web01" in payload["message"]
    assert "PERSISTENCE" in payload["message"]
    assert "42 behaviours" in payload["message"]
    # HIGH without analyst classification falls back to P2 / 4h SLA topic
    assert payload["topicId"] == 19
    assert payload["priorityId"] == 3


def test_ticket_payload_defaults_when_fields_missing():
    payload = osticket_bridge.ticket_payload("case-1", {})
    assert payload["subject"] == "Suspicious endpoint activity on unknown host (case-1)"
    assert "case-1" in payload["message"]
    assert payload["priorityId"] == 2  # MEDIUM -> P3 -> normal
    assert payload["topicId"] == 20


def test_api_path_matches_osticket_1_17():
    # /api/http.php/tickets.json answers 400 on this image; /api/tickets.json is correct.
    assert osticket_bridge.OSTICKET_API_PATH == "/api/tickets.json"


def test_payload_carries_required_osticket_ids():
    payload = osticket_bridge.ticket_payload("case-7", {"highest_severity": "LOW"})
    assert payload["alert"] == "1"
    assert payload["topicId"] == 21  # LOW -> P4
    assert payload["priorityId"] == 1
    assert payload["source"] == "API"
    # Department and SLA come from the help topic, not from unsupported API fields.
    assert "dept_id" not in payload and "sla_id" not in payload


def test_api_key_bootstrap_script_present():
    root = Path(__file__).resolve().parents[1]
    script = root / "docker" / "osticket" / "bootstrap_api_key.sh"
    assert script.exists(), "the API key bootstrap script documents/fixes the 401 case"
    text = script.read_text()
    assert "ost_api_key" in text and "ipaddr" in text


def test_confirmed_priority_overrides_severity():
    case = {"highest_severity": "LOW", "priority": "P1"}
    payload = osticket_bridge.ticket_payload("case-5", case)
    assert payload["topicId"] == 18  # P1 SLA topic
    assert payload["priorityId"] == 4
    assert "Priority: P1 (analyst confirmed)" in payload["message"]


def test_severity_fallback_is_explicit():
    payload = osticket_bridge.ticket_payload("case-6", {"highest_severity": "HIGH"})
    assert payload["topicId"] == 19
    assert "Priority: P2 (severity fallback)" in payload["message"]
