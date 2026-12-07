"""Tests for the shared case metrics and reconciliation tool."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METRICS_PATH = ROOT / "lynx" / "quality" / "case_metrics.py"
RECONCILE_PATH = ROOT / "lynx" / "quality" / "reconcile_cases.py"


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_compute_aggregate_uses_highest_severity_and_weight():
    metrics = load(METRICS_PATH, "case_metrics")
    behaviours = [
        {"severity": "LOW", "priority_score": 10},
        {"severity": "HIGH", "priority_score": 10},
    ]
    aggregate = metrics.compute_aggregate(behaviours)
    assert aggregate["highest_severity"] == "HIGH"
    assert aggregate["risk_score"] == 60.0
    assert aggregate["behavior_count"] == 2


def test_compute_aggregate_defaults_missing_priority_score():
    metrics = load(METRICS_PATH, "case_metrics")
    aggregate = metrics.compute_aggregate([{"severity": "MEDIUM"}])
    assert aggregate["highest_severity"] == "MEDIUM"
    assert aggregate["risk_score"] == 100.0


def test_compute_aggregate_empty_list():
    metrics = load(METRICS_PATH, "case_metrics")
    aggregate = metrics.compute_aggregate([])
    assert aggregate["highest_severity"] == "MEDIUM"
    assert aggregate["risk_score"] == 0.0
    assert aggregate["behavior_count"] == 0


def test_reconcile_script_exposes_compute_aggregate():
    reconcile = load(RECONCILE_PATH, "reconcile_cases")
    assert reconcile.compute_aggregate([{"severity": "CRITICAL", "priority_score": 25}])["risk_score"] == 100.0


def test_bundle_case_006_recomputes_to_expected_values():
    import gzip
    import json

    metrics = load(METRICS_PATH, "case_metrics")
    path = ROOT / "datasets" / "bundle" / "behaviors" / "CASE-006.json.gz"
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        behaviours = json.load(handle)["behaviors"]
    aggregate = metrics.compute_aggregate(behaviours)
    assert aggregate["highest_severity"] == "HIGH"
    assert aggregate["risk_score"] == 6585.0
    assert aggregate["behavior_count"] == 52
