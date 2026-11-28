"""L1 case workflow tests: transitions, closure rules, escalation pack,
asset-aware priority, and the false-positive triage helpers.

Pure functions only — no Elasticsearch required.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lynx" / "backend_lynx_console"))
sys.path.insert(0, str(ROOT / "lynx" / "quality"))

import case_workflow as wf  # noqa: E402
import false_positive_triage as fpt  # noqa: E402


# --- ticket-first ------------------------------------------------------------
def test_actions_blocked_without_ticket():
    ok, error = wf.ticket_gate({"case_id": "CASE-X", "status": "OPEN"})
    assert not ok
    assert "ticket" in error.lower()


def test_actions_allowed_after_ticket():
    ok, error = wf.ticket_gate({"case_id": "CASE-X", "osticket_ticket_id": "916999"})
    assert ok and error is None


# --- proposed priority -------------------------------------------------------
def test_proposed_priority_uses_severity_and_asset_criticality():
    assets = [{"host": "win-soc-01", "criticality": "high"}]
    case = {"highest_severity": "HIGH", "grouped_by": {"shared_host": "win-soc-01"}}
    proposal = wf.proposed_priority(case, assets)
    assert proposal["priority"] == "P1"
    assert proposal["impact_basis"] == "HIGH"
    assert proposal["urgency_basis"] == "HIGH"


def test_proposed_priority_falls_back_for_unknown_asset():
    case = {"highest_severity": "LOW", "grouped_by": {"shared_host": "other"}}
    proposal = wf.proposed_priority(case, [])
    assert proposal["priority"] == "P4"
    assert proposal["asset_criticality"] == "unknown"


# --- lifecycle ---------------------------------------------------------------
def test_open_to_investigating_allowed():
    ok, error = wf.validate_transition("OPEN", "INVESTIGATING")
    assert ok, error


def test_cannot_close_twice():
    ok, error = wf.validate_transition("CLOSED", "CLOSED")
    assert not ok and error


def test_escalated_cannot_go_back_to_open():
    ok, _ = wf.validate_transition("ESCALATED", "OPEN")
    assert not ok


def test_unknown_status_rejected():
    ok, error = wf.validate_transition("OPEN", "WHATEVER")
    assert not ok and "Unknown status" in error


# --- closure rules -----------------------------------------------------------
def test_closure_requires_outcome():
    ok, error = wf.validate_closure(None, "looks benign to me, checked the host")
    assert not ok and "outcome" in error.lower()


def test_closure_requires_a_real_reason():
    ok, error = wf.validate_closure("FALSE_POSITIVE", "ok")
    assert not ok and str(wf.MIN_CLOSURE_NOTE_CHARS) in error


def test_closure_accepts_valid_case():
    ok, error = wf.validate_closure(
        "FALSE_POSITIVE",
        "whoami is normal for the helpdesk admin session; no child process, no network")
    assert ok, error


# --- escalation pack ---------------------------------------------------------
def test_escalation_requires_ruled_out():
    pack, problems = wf.build_escalation_pack(
        "CASE-001", "Encoded powershell from an unusual parent process",
        ["EID 1 powershell -enc at 10:02"], [], ["IR-003"])
    assert any("ruled_out" in p for p in problems)
    assert pack["case_id"] == "CASE-001"


def test_escalation_complete_pack():
    pack, problems = wf.build_escalation_pack(
        "CASE-001",
        "Encoded powershell from an unusual parent process, NDR corroborates C2",
        ["EID 1 powershell -enc at 10:02", "23 HTTP flows to 10.77.30.10"],
        ["SCCM deployment: no SCCM job in the window"],
        ["IR-003", "BEH-ABC123"])
    assert problems == []
    assert pack["ruled_out"] and pack["evidence"]


# --- assets and priority -----------------------------------------------------
ASSETS = [
    {"host": "win-soc-01", "criticality": "high", "owner": "lab"},
    {"host": "web01", "criticality": "medium", "owner": "lab"},
]


def test_asset_lookup_is_case_insensitive():
    assert wf.asset_for_host(ASSETS, "WIN-SOC-01")["criticality"] == "high"


def test_unknown_asset_is_low_trust():
    asset = wf.asset_for_host(ASSETS, "random-host")
    assert asset["criticality"] == "unknown"
    assert "inventory" in asset["matrix_note"]


def test_priority_uses_asset_criticality():
    high_asset = wf.effective_priority(20000, "high")
    low_asset = wf.effective_priority(20000, "low")
    assert high_asset["priority_score"] > low_asset["priority_score"]
    assert high_asset["risk_band"] == "high"


def test_case_context_enriches_case():
    case = {"case_id": "CASE-001", "risk_score": 4000,
            "grouped_by": {"shared_host": "web01"}}
    ctx = wf.case_context(case, ASSETS)
    assert ctx["asset"]["criticality"] == "medium"
    assert ctx["priority_score"] > 0
    assert ctx["assignee"] is None


def test_missing_asset_file_is_not_an_error():
    assert wf.load_assets("/nonexistent/assets.json") == []


# --- audit trail mapping -----------------------------------------------------
def test_status_maps_to_expected_actions():
    assert wf.action_for_status("ESCALATED") == "ESCALATE"
    assert wf.action_for_status("CLOSED", "FALSE_POSITIVE") == "FALSE_POSITIVE"
    assert wf.action_for_status("CLOSED", "TRUE_POSITIVE") == "CONFIRMED_MALICIOUS"
    assert wf.action_for_status("CLOSED", "DUPLICATE") == "RESOLVED"


# --- false-positive triage helpers ------------------------------------------
def test_group_behaviors_counts_and_samples():
    behaviors = [
        {"profile": "whoami_execution", "severity": "LOW",
         "command_line": "whoami /all", "host": "web01"},
        {"profile": "whoami_execution", "severity": "LOW",
         "command_line": "whoami /all", "host": "web01"},
        {"profile": "ping_sweep", "severity": "LOW",
         "command_line": "ping -n 1 10.0.0.1", "host": "web01"},
    ]
    groups = fpt.group_behaviors(behaviors)
    assert groups[0]["profile"] == "whoami_execution"
    assert groups[0]["count"] == 2
    assert len(groups[0]["samples"]) == 1  # duplicate command line kept once


def test_fp_report_renders_markdown_and_totals():
    groups = fpt.group_behaviors([
        {"profile": "reg_query", "mitre_technique": "T1012", "severity": "LOW",
         "command_line": "reg query HKCU", "host": "win-soc-01"}])
    report = fpt.render_report(groups, host_label="win-soc-01", hours=24)
    assert "False-positive triage" in report
    assert "reg_query" in report
    assert "Behaviors observed" in report
    assert "| 1 |" in report


def test_case_context_derives_origin_when_missing():
    replay = wf.case_context({"case_id": "CASE-004", "risk_score": 100,
                              "created_at": "2026-06-10T17:39:00"}, [])
    assert replay["data_origin"] == "replay"
    live = wf.case_context({"case_id": "CASE-011", "risk_score": 100,
                            "created_at": "2026-10-30T10:30:00"}, [])
    assert live["data_origin"] == "live"


def test_asset_lookup_accepts_aliases():
    assets = [{"host": "win-soc-01", "criticality": "high",
               "aliases": ["win-soc-lab", "WIN-SOC-01"]}]
    for name in ("win-soc-01", "WIN-SOC-01", "win-soc-lab", "Win-Soc-Lab"):
        assert wf.asset_for_host(assets, name)["criticality"] == "high"
    assert wf.asset_for_host(assets, "other-host")["criticality"] == "unknown"


def test_current_shift_segment_boundaries():
    from datetime import datetime
    cases = [
        (datetime(2026, 11, 27, 7, 0), "07-15"),
        (datetime(2026, 11, 27, 14, 59), "07-15"),
        (datetime(2026, 11, 27, 15, 0), "15-23"),
        (datetime(2026, 11, 27, 22, 59), "15-23"),
        (datetime(2026, 11, 27, 23, 0), "23-07"),
        (datetime(2026, 11, 28, 6, 59), "23-07"),
    ]
    for when, expected in cases:
        assert wf.current_shift_segment(when) == expected


def test_case_context_includes_priority_proposal():
    assets = [{"host": "win-soc-01", "criticality": "high"}]
    case = {"case_id": "CASE-X", "risk_score": 10000, "highest_severity": "HIGH",
            "grouped_by": {"shared_host": "win-soc-01"},
            "created_at": "2026-10-30T10:30:00"}
    ctx = wf.case_context(case, assets)
    assert ctx["priority_proposal"]["priority"] == "P1"
