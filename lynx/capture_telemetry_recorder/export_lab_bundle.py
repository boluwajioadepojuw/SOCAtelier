#!/usr/bin/env python3
"""export_lab_bundle.py - export the WHOLE lab to datasets/bundle/.

Why this exists: the original datasets shipped cases and behaviours only. The
Process tree, Raw events and Cross-layer tabs read RAW telemetry, which lived
only in the Elasticsearch docker volume. A fresh clone therefore had empty tabs,
and a docker volume prune would have destroyed the live evidence.

This script exports, gzipped:
  cases.json.gz            all case documents
  actions.json.gz          analyst action trail
  behaviors/CASE-XXX.json.gz
  raw/CASE-XXX.json.gz     raw process events for the case window (tree source)
  ndr/CASE-XXX.json.gz     network records for the case window (cross-layer)
  manifest.json.gz         counts + host per case

Import the bundle on a fresh cluster with import_lab_bundle.py.

Usage:
    ES_PASS='<password>' python3 lynx/capture_telemetry_recorder/export_lab_bundle.py
"""
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from elasticsearch import Elasticsearch

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

ROOT = Path(__file__).resolve().parent.parent.parent
BUNDLE = ROOT / "datasets" / "bundle"

RAW_INDEXES = ("logs-winlog.winlog-default,logs-windows.*,"
               "logs-endpoint.events.process-*,lynx-raw-evidence,"
               "logs-june10-sysmon-replay")
NDR_INDEXES = "filebeat-*,logs-endpoint.events.network-*"

MAX_BEHAVIOURS = 10000  # Elastic result-window limit
MAX_RAW = 3000
MAX_NDR = 3000


def dump(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump(payload, fh)


def window(behaviours):
    """+-15 min around the behaviours of a case (same window the tree uses)."""
    stamps = [b.get("timestamp") for b in behaviours if b.get("timestamp")]
    if not stamps:
        return None, None
    parse = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
    return ((parse(min(stamps)) - timedelta(minutes=15)).isoformat(),
            (parse(max(stamps)) + timedelta(minutes=15)).isoformat())


def normalize_raw(doc: dict) -> dict:
    """Give endpoint process events the fields the tree builders filter on.

    Windows endpoint docs carry event.action but no event.code; the Windows
    builder filters on event.code == '1'. Linux docs need event.action == 'exec'.
    """
    event = doc.setdefault("event", {})
    dataset = ((doc.get("data_stream") or {}).get("dataset")
               or event.get("dataset") or "")
    host_os = (((doc.get("host") or {}).get("os")) or {}).get("type")
    if "endpoint.events.process" in dataset or event.get("category") in ("process",):
        if not event.get("code"):
            event["code"] = "1"
        if host_os == "linux" and not event.get("action"):
            event["action"] = "exec"
    return doc


def normalize_ndr(doc: dict) -> dict:
    """Suricata docs are queried by timestamp range; keep one ISO timestamp."""
    ts = doc.get("timestamp") or doc.get("@timestamp")
    if ts:
        doc["timestamp"] = ts
    if not doc.get("event_type"):
        doc["event_type"] = "alert" if (doc.get("alert") or {}).get("signature") else "netflow"
    return doc


def main() -> int:
    if not ES_PASS:
        print("[note] ES_PASS is empty: fine if Elasticsearch has security disabled")
    es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS), request_timeout=60)

    cases = [h["_source"] for h in es.search(
        index="lynx-cases", body={"size": 1000, "sort": [{"created_at": "asc"}]})["hits"]["hits"]]
    actions = [h["_source"] for h in es.search(
        index="lynx-actions", body={"size": 5000})["hits"]["hits"]]

    dump(BUNDLE / "cases.json.gz", {"ok": True, "cases": cases,
                                    "exported_at": datetime.now(timezone.utc).isoformat()})
    dump(BUNDLE / "actions.json.gz", {"ok": True, "actions": actions})

    manifest = {"exported_at": datetime.now(timezone.utc).isoformat(),
                "cases": [], "raw_docs": 0, "ndr_docs": 0,
                "duplicate_behaviours_skipped": 0}
    seen_behaviours = set()
    seen_raw = set()
    seen_ndr = set()
    for case in cases:
        cid = case.get("case_id")
        if not cid:
            continue
        resp = es.search(index="lynx-behaviors", body={
            "size": MAX_BEHAVIOURS, "sort": [{"timestamp": "asc"}],
            "query": {"term": {"case_id.keyword": cid}}})
        behaviours = [h["_source"] for h in resp["hits"]["hits"]]
        # A behaviour can belong to more than one case document; the cluster
        # keeps one _id per behaviour_id, so export it only once.
        unique = []
        for beh in behaviours:
            bid = beh.get("behavior_id")
            if bid and bid in seen_behaviours:
                manifest["duplicate_behaviours_skipped"] += 1
                continue
            if bid:
                seen_behaviours.add(bid)
            unique.append(beh)
        behaviours = unique
        dump(BUNDLE / "behaviors" / f"{cid}.json.gz", {"behaviors": behaviours})

        host = behaviours[0].get("host") if behaviours else (
            (case.get("grouped_by") or {}).get("shared_host"))
        start, end = window(behaviours)
        raw, ndr = [], []
        if host and start:
            try:
                r = es.search(index=RAW_INDEXES, ignore_unavailable=True,
                              allow_no_indices=True, body={
                                  "size": MAX_RAW,
                                  "query": {"bool": {
                                      "must": [{"term": {"host.name": host}}],
                                      "filter": [{"range": {"@timestamp": {"gte": start, "lte": end}}}]}},
                                  "sort": [{"@timestamp": "asc"}]})
                raw = [{"_index": h["_index"], "_source": normalize_raw(h["_source"])}
                       for h in r["hits"]["hits"]]
            except Exception as exc:
                print(f"[warn] raw export {cid}: {exc}")
            try:
                r = es.search(index=NDR_INDEXES, ignore_unavailable=True,
                              allow_no_indices=True, body={
                                  "size": MAX_NDR,
                                  "query": {"range": {"timestamp": {"gte": start, "lte": end}}},
                                  "sort": [{"timestamp": "asc"}]})
                ndr = [{"_index": h["_index"], "_source": normalize_ndr(h["_source"])}
                       for h in r["hits"]["hits"]]
            except Exception as exc:
                print(f"[warn] ndr export {cid}: {exc}")

        # A raw/NDR record can fall inside several case windows: export it once.
        def _dedupe(docs, seen):
            out = []
            for d in docs:
                key = json.dumps(d.get("_source", {}), sort_keys=True)
                if key in seen:
                    continue
                seen.add(key)
                out.append(d)
            return out

        raw = _dedupe(raw, seen_raw)
        ndr = _dedupe(ndr, seen_ndr)
        dump(BUNDLE / "raw" / f"{cid}.json.gz", {"docs": raw})
        dump(BUNDLE / "ndr" / f"{cid}.json.gz", {"docs": ndr})
        manifest["cases"].append({"case_id": cid, "host": host,
                                  "behaviours": len(behaviours),
                                  "raw": len(raw), "ndr": len(ndr)})
        manifest["raw_docs"] += len(raw)
        manifest["ndr_docs"] += len(ndr)
        print(f"{cid}: {len(behaviours)} behaviours, {len(raw)} raw, {len(ndr)} ndr")

    dump(BUNDLE / "manifest.json.gz", manifest)
    print(f"bundle written to {BUNDLE}")
    print(f"cases={len(cases)} raw_docs={manifest['raw_docs']} ndr_docs={manifest['ndr_docs']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
