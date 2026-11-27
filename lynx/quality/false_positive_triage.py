#!/usr/bin/env python3
"""false_positive_triage.py — measure detection quality on a benign window.

Detection coverage ("a rule exists for technique T") is not detection quality.
This tool produces the artefact that actually answers the interview question:
"what is the false-positive rate of your rules, and how did you tune them?"

Method: run it against a window of NORMAL activity, group the behaviors your
rules fired by profile, then label each group. Every group must be labelled
either EXPECTED (legitimate admin) or REAL (could matter). The report is the
evidence; the labels are the analyst's job — the tool never guesses.

Usage:
    ES_PASS='...' python3 lynx/quality/false_positive_triage.py --hours 24 --out report.md
    ES_PASS='...' python3 lynx/quality/false_positive_triage.py --hours 8 --host win-soc-01

No Elasticsearch needed to unit-test the pure helpers (group_behaviors, render_report).
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone

PROFILES_LABELS = ("EXPECTED (benign)", "REAL (needs review)")

REPORT_TEMPLATE = """# False-positive triage — {host_label}

| Field | Value |
| --- | --- |
| Window | {window_start} -> {window_end} ({hours} h) |
| Hosts | {host_label} |
| Behaviors observed | {total_behaviors} |
| Unique profiles | {unique_profiles} |
| Analyst | {analyst} |
| Date | {date} |

## Method

1. Detector ran over a period of **normal, expected activity** (no attack scenario).
2. Every behavior produced by a rule in that window is a false positive by
   definition: the activity was legitimate.
3. Groups are labelled below. A profile with a high count is a tuning candidate;
   the exclusion filter column records what was added to the rule.

## Findings

| Profile | Technique | Severity | Count | Label | Root cause | Exclusion filter added |
| --- | --- | --- | --- | --- | --- | --- |
{rows}

## Tuning actions

{actions}

## Result

- Tracked profiles: {unique_profiles}
- Behaviors caused by legitimate activity: {total_behaviors}
- Profiles tuned with exclusions: _fill after the tuning commit_
- Measured false-positive reduction: _fill before/after with real counts_

## Limitations

- This measures one host over one window. It is a sample, not a corpus.
- A rule with zero hits here is not proven clean: absence of evidence is not evidence.
- Exclusions reduce false positives but can create false negatives; re-run the
  Atomic Red Team benchmark after every tuning change.
"""


def group_behaviors(behaviors):
    """Group behaviors by profile. Pure; the unit of triage is the profile."""
    groups = {}
    for b in behaviors or []:
        profile = b.get("profile") or "unknown"
        group = groups.setdefault(profile, {
            "profile": profile,
            "technique": b.get("mitre_technique") or "unknown",
            "severity": b.get("severity") or "unknown",
            "confidence": b.get("confidence") or "unknown",
            "count": 0,
            "samples": [],
            "hosts": set(),
        })
        group["count"] += 1
        group["hosts"].add(b.get("host") or "unknown")
        cmd = (b.get("command_line") or "").strip()
        if cmd and cmd not in group["samples"] and len(group["samples"]) < 3:
            group["samples"].append(cmd)
    out = []
    for g in groups.values():
        g["hosts"] = sorted(g["hosts"])
        out.append(g)
    out.sort(key=lambda g: (-g["count"], g["profile"]))
    return out


def render_report(groups, host_label="all hosts", window_start="", window_end="",
                  hours=24, analyst="analyst"):
    """Render the markdown report. Pure: same inputs, same text."""
    rows = []
    for g in groups:
        sample = " / ".join(g.get("samples") or [])[:80].replace("|", "\\|")
        rows.append(
            f"| {g['profile']} | {g['technique']} | {g['severity']} | {g['count']} | "
            f"_label_ | {sample or '_none_'} | _none_ |")
    actions = "\n".join(
        f"- {g['profile']} ({g['count']} hits): _add exclusion / lower severity / keep as context_"
        for g in groups) or "- (no profiles fired in this window)"
    return REPORT_TEMPLATE.format(
        host_label=host_label,
        window_start=window_start,
        window_end=window_end,
        hours=hours,
        total_behaviors=sum(g["count"] for g in groups),
        unique_profiles=len(groups),
        analyst=analyst,
        date=datetime.now(timezone.utc).strftime("%d/%m/%Y"),
        rows="\n".join(rows) or "| _none_ | | | | | | |",
        actions=actions,
    )


def fetch_behaviors(hours=24, host=None):
    """Query lynx-behaviors for the window. Imported lazily: tests need no ES."""
    from elasticsearch import Elasticsearch
    es = Elasticsearch(
        os.environ.get("ES_URL", "http://localhost:9200"),
        basic_auth=(os.environ.get("ES_USER", "elastic"),
                    os.environ.get("ES_PASS", "")),
        request_timeout=30,
    )
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    must = [{"range": {"timestamp": {"gte": since}}}]
    if host:
        must.append({"term": {"host.keyword": host}})
    resp = es.search(index="lynx-behaviors", body={
        "size": 5000,
        "query": {"bool": {"must": must}},
        "sort": [{"timestamp": {"order": "asc"}}],
        "_source": ["profile", "mitre_technique", "severity", "confidence",
                    "host", "command_line"],
    })
    return [h["_source"] for h in resp["hits"]["hits"]]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--host", default=None)
    ap.add_argument("--out", default=None, help="write markdown here (default: stdout)")
    args = ap.parse_args()

    behaviors = fetch_behaviors(args.hours, args.host)
    groups = group_behaviors(behaviors)
    now = datetime.now(timezone.utc)
    report = render_report(
        groups,
        host_label=args.host or "all hosts",
        window_start=(now - timedelta(hours=args.hours)).strftime("%d/%m/%Y %H:%M"),
        window_end=now.strftime("%d/%m/%Y %H:%M"),
        hours=args.hours,
    )
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"wrote {args.out}: {len(behaviors)} behaviors, {len(groups)} profiles")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
