#!/usr/bin/env python3
"""Recompute case severity and risk from the behaviour records.

The behaviour index is the source of truth. Older replay imports copied a
stale highest_severity into the case document, so this tool reports and,
with --apply, fixes the difference.

Usage:
    python3 lynx/quality/reconcile_cases.py            # dry run
    python3 lynx/quality/reconcile_cases.py --apply    # write changes
"""

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

QUALITY_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(QUALITY_DIR))
from case_metrics import compute_aggregate  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def load_env():
    env = {}
    path = ROOT / "lynx" / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key] = value.strip().strip('"').strip("'")
    for key in ("ES_URL", "ES_USER", "ES_PASS"):
        env.setdefault(key, os.environ.get(key, ""))
    return env


def es_request(env, method, path, body=None):
    url = env["ES_URL"].rstrip("/") + path
    ctx = ssl._create_unverified_context()
    auth = base64.b64encode(
        f"{env['ES_USER']}:{env['ES_PASS']}".encode()
    ).decode()
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=120, context=ctx) as response:
        raw = response.read()
        return json.loads(raw) if raw else {}



def fetch_cases(env):
    response = es_request(
        env,
        "POST",
        "/lynx-cases/_search",
        {
            "size": 100,
            "sort": [{"case_id.keyword": {"order": "asc"}}],
            "_source": [
                "case_id",
                "highest_severity",
                "risk_score",
                "behavior_count",
            ],
        },
    )
    return response["hits"]["hits"]


def fetch_behaviors(env, case_id):
    response = es_request(
        env,
        "POST",
        "/lynx-behaviors/_search",
        {
            "size": 10000,
            "query": {"term": {"case_id.keyword": case_id}},
            "_source": ["severity", "priority_score"],
        },
    )
    return [hit["_source"] for hit in response["hits"]["hits"]]


def case_diff(case):
    old_severity = str(case.get("highest_severity") or "").upper()
    old_risk = float(case.get("risk_score") or 0)
    old_count = int(case.get("behavior_count") or 0)
    aggregate = compute_aggregate(case["behaviors"])
    changed = (
        old_severity != aggregate["highest_severity"]
        or abs(old_risk - aggregate["risk_score"]) > 0.05
        or old_count != aggregate["behavior_count"]
    )
    return {
        "case_id": case["case_id"],
        "doc_id": case["doc_id"],
        "old_severity": old_severity,
        "new_severity": aggregate["highest_severity"],
        "old_risk": old_risk,
        "new_risk": aggregate["risk_score"],
        "old_count": old_count,
        "new_count": aggregate["behavior_count"],
        "changed": changed,
        "aggregate": aggregate,
    }


def apply_change(env, diff, write_action_log=True):
    es_request(
        env,
        "POST",
        "/lynx-cases/_update/" + diff["doc_id"] + "?refresh=true",
        {
            "doc": {
                "highest_severity": diff["new_severity"],
                "risk_score": diff["new_risk"],
                "behavior_count": diff["new_count"],
            }
        },
    )
    if not write_action_log:
        return
    note = (
        "Data quality reconciliation: case severity "
        f"{diff['old_severity']} -> {diff['new_severity']}, "
        f"risk {diff['old_risk']} -> {diff['new_risk']}, "
        f"behaviours {diff['old_count']} -> {diff['new_count']}; "
        "recomputed from behaviour records."
    )
    es_request(
        env,
        "POST",
        "/lynx-actions/_doc?refresh=true",
        {
            "case_id": diff["case_id"],
            "action": "NOTE",
            "actor": "data-quality",
            "note": note,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="write the changes")
    parser.add_argument(
        "--skip-action-log",
        action="store_true",
        help="do not write a NOTE action for each changed case",
    )
    args = parser.parse_args()

    env = load_env()
    if not all(env.get(key) for key in ("ES_URL", "ES_USER", "ES_PASS")):
        raise SystemExit("ES_URL, ES_USER and ES_PASS must be set in lynx/.env")

    cases = []
    for hit in fetch_cases(env):
        source = dict(hit["_source"])
        source["doc_id"] = hit["_id"]
        source["behaviors"] = fetch_behaviors(env, source["case_id"])
        cases.append(source)

    diffs = [case_diff(case) for case in cases]
    changed = [diff for diff in diffs if diff["changed"]]

    print(f"{'case':10} {'severity':20} {'risk':24} {'behaviours':16}")
    for diff in diffs:
        marker = "*" if diff["changed"] else " "
        print(
            f"{marker}{diff['case_id']:9} "
            f"{diff['old_severity'] or '-':8} -> {diff['new_severity']:8} "
            f"{diff['old_risk']:9.1f} -> {diff['new_risk']:9.1f}   "
            f"{diff['old_count']:5} -> {diff['new_count']:5}"
        )

    print()
    if not changed:
        print("No differences. Cases already match the behaviour records.")
        return 0

    print(f"{len(changed)} case(s) differ from the behaviour records.")
    if not args.apply:
        print("Dry run only. Re-run with --apply to write the changes.")
        return 0

    backup = {
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "cases": [
            {
                "case_id": case["case_id"],
                "doc_id": case["doc_id"],
                "highest_severity": case.get("highest_severity"),
                "risk_score": case.get("risk_score"),
                "behavior_count": case.get("behavior_count"),
            }
            for case in cases
        ],
    }
    backup_path = Path("/tmp") / (
        "lynx_case_reconcile_backup_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".json"
    )
    backup_path.write_text(json.dumps(backup, indent=2), encoding="utf-8")
    print(f"Backup written to {backup_path}")

    for diff in changed:
        apply_change(env, diff, write_action_log=not args.skip_action_log)
        print(
            f"[UPDATED] {diff['case_id']}: "
            f"{diff['old_severity']} -> {diff['new_severity']}, "
            f"risk {diff['old_risk']} -> {diff['new_risk']}"
        )
    print("Done. Re-run without --apply to verify there are no differences.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
