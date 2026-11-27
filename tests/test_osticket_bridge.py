"""Smoke tests: osticket_bridge payload builder (no live ES/osTicket)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lynx" / "bridge_osticket_ticket_automation"))

import osticket_bridge


def test_ticket_payload_shape():
    case = {
        "title": "Suspicious login burst",
        "highest_severity": "HIGH",
        "host": "web01",
        "tactics": ["InitialAccess"],
        "blast_radius": 2,
        "risk_score": 320.0,
        "behavior_ids": ["b1", "b2", "b3"],
    }
    payload = osticket_bridge.ticket_payload("case-99", case)
    assert payload["subject"].startswith("[Lynx HIGH]")
    assert "Suspicious login burst" in payload["name"]
    assert "web01" in payload["message"]
    assert "InitialAccess" in payload["message"]
    assert payload["dept_id"] == "1"
    assert "case-99" in payload["message"]


def test_ticket_payload_defaults_when_fields_missing():
    payload = osticket_bridge.ticket_payload("case-1", {})
    assert payload["subject"].startswith("[Lynx MED]")
    assert "case-1" in payload["message"]


def test_api_path_matches_osticket_1_17():
    # /api/http.php/tickets.json answers 400 on this image; /api/tickets.json is correct.
    assert osticket_bridge.OSTICKET_API_PATH == "/api/tickets.json"


def test_payload_carries_required_osticket_ids():
    payload = osticket_bridge.ticket_payload("case-7", {"highest_severity": "LOW"})
    assert payload["alert"] == "1"
    assert payload["dept_id"] and payload["topic_id"] and payload["priority_id"]
    assert payload["source"] == "API"


def test_api_key_bootstrap_script_present():
    root = Path(__file__).resolve().parents[1]
    script = root / "docker" / "osticket" / "bootstrap_api_key.sh"
    assert script.exists(), "the API key bootstrap script documents/fixes the 401 case"
    text = script.read_text()
    assert "ost_api_key" in text and "ipaddr" in text
