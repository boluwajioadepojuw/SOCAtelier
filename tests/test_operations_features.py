"""Operator-console features: classification, playbook resolution, handover,
and the NOC availability probe helpers. Pure functions only."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lynx" / "backend_lynx_console"))
sys.path.insert(0, str(ROOT / "lynx" / "quality"))

import case_workflow as wf  # noqa: E402
import availability_probe as ap  # noqa: E402


# --- ticket classification ---------------------------------------------------
def test_priority_matrix():
    assert wf.compute_priority("HIGH", "HIGH")["priority"] == "P1"
    assert wf.compute_priority("HIGH", "HIGH")["response_target_minutes"] == 15
    assert wf.compute_priority("HIGH", "MEDIUM")["priority"] == "P2"
    assert wf.compute_priority("LOW", "HIGH")["priority"] == "P3"
    assert wf.compute_priority("LOW", "LOW")["priority"] == "P4"


def test_priority_rejects_unknown_levels():
    assert wf.compute_priority("URGENT", "HIGH") is None
    assert wf.compute_priority(None, None) is None


def test_classification_requires_all_three_fields():
    ok, problems = wf.validate_classification("PHISHING", "HIGH", "HIGH")
    assert ok and problems == []
    ok, problems = wf.validate_classification("PHISHING", "", "HIGH")
    assert not ok and any("impact" in p for p in problems)
    ok, problems = wf.validate_classification("NOT_A_CATEGORY", "LOW", "LOW")
    assert not ok and any("category" in p for p in problems)


# --- playbook resolution -----------------------------------------------------
def test_playbook_resolution_by_profile():
    assert wf.playbook_for("lsass_process_access")["id"] == "04"
    assert wf.playbook_for("registry_run_key_write")["id"] == "03"
    assert wf.playbook_for("exe_dropped_temp")["id"] == "06"
    assert wf.playbook_for("powershell_encoded_exec")["id"] == "02"
    assert wf.playbook_for("ping_sweep")["id"] == "08"
    assert wf.playbook_for("psexec_lateral")["id"] == "07"
    assert wf.playbook_for("linux_shadow_read")["id"] == "04"


def test_playbook_falls_back_to_triage_method():
    book = wf.playbook_for("some_unknown_profile")
    assert book["id"] == "00"
    assert book["file"] == "TRIAGE_METHOD.md"


def test_every_playbook_file_exists():
    ops = ROOT / "operations"
    for book in wf.PLAYBOOKS.values():
        path = ops / book["file"] if book["id"] == "00" else ops / "playbooks" / book["file"]
        assert path.exists(), f"missing playbook file: {path}"


# --- shift handover ----------------------------------------------------------
def test_handover_snapshot_counts():
    cases = [
        {"case_id": "CASE-1", "status": "OPEN", "assignee": "analyst", "priority": "P2"},
        {"case_id": "CASE-2", "status": "ESCALATED", "assignee": None, "priority": "P1"},
        {"case_id": "CASE-3", "status": "CLOSED"},
    ]
    doc = wf.build_handover("07-15", "analyst", "watch CASE-1 next shift", cases)
    snap = doc["snapshot"]
    assert snap["open_count"] == 2
    assert snap["escalated_count"] == 1
    assert snap["closed_count"] == 1
    assert doc["segment"] == "07-15"
    assert "07-15" in doc["shift_id"]
    assert doc["note"] == "watch CASE-1 next shift"


def test_handover_rejects_unknown_segment_label():
    doc = wf.build_handover("99-99", "analyst", "note", [])
    assert doc["segment"] == "unknown"


# --- NOC availability probe --------------------------------------------------
def test_specs_from_assets_adds_ping_and_ports():
    specs = ap.specs_from_assets([
        {"host": "web01", "criticality": "medium", "ping": True, "ports": [22, 443]},
        {"host": "db01", "criticality": "high", "ping": False, "ports": [5432]},
    ])
    assert specs[0]["host"] == "web01"
    assert [c["type"] for c in specs[0]["checks"]] == ["icmp", "tcp", "tcp"]
    assert [c["type"] for c in specs[1]["checks"]] == ["tcp"]
    assert specs[1]["checks"][0]["port"] == 5432


def test_summarise_up_degraded_down_and_order():
    rows = [
        {"host": "a", "check": "icmp", "ok": True, "latency_ms": 1.2, "criticality": "high"},
        {"host": "a", "check": "tcp/22", "ok": True, "latency_ms": 3.0, "criticality": "high"},
        {"host": "b", "check": "icmp", "ok": True, "latency_ms": 2.0, "criticality": "medium"},
        {"host": "b", "check": "tcp/22", "ok": False, "latency_ms": None, "criticality": "medium"},
        {"host": "c", "check": "icmp", "ok": False, "latency_ms": None, "criticality": "low"},
        {"host": "c", "check": "tcp/22", "ok": False, "latency_ms": None, "criticality": "low"},
    ]
    hosts = ap.summarise(rows)
    by_host = {h["host"]: h for h in hosts}
    assert by_host["a"]["status"] == "UP"
    assert by_host["b"]["status"] == "DEGRADED"
    assert by_host["c"]["status"] == "DOWN"
    # DOWN hosts are listed first for the operator
    assert hosts[0]["host"] == "c"
    assert by_host["a"]["checks_passed"] == 2
