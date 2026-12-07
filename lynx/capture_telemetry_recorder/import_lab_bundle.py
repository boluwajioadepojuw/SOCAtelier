#!/usr/bin/env python3
"""import_lab_bundle.py - import datasets/bundle/ into a fresh Elasticsearch.

Counterpart of export_lab_bundle.py. After this, a fresh clone renders every
case tab, because the raw process events (tree) and network records
(cross-layer) are in the cluster again.

Indices written:
  lynx-cases, lynx-behaviors, lynx-actions   (create-only, safe to re-run)
  lynx-raw-evidence                          (raw process events, mapped)
  filebeat-lynx-archive                      (NDR records, mapped for filebeat-*)

Usage:
    python3 lynx/capture_telemetry_recorder/import_lab_bundle.py
    ES_PASS='<password>' python3 lynx/capture_telemetry_recorder/import_lab_bundle.py
"""
import gzip
import hashlib
import json
import os
import sys
from pathlib import Path

from elasticsearch import Elasticsearch, helpers

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

ROOT = Path(__file__).resolve().parent.parent.parent
BUNDLE = ROOT / "datasets" / "bundle"
QUALITY_DIR = ROOT / "lynx" / "quality"
sys.path.insert(0, str(QUALITY_DIR))
from case_metrics import compute_aggregate  # noqa: E402

RAW_INDEX = "lynx-raw-evidence"
NDR_INDEX = "filebeat-lynx-archive"

RAW_MAPPING = {"properties": {
    "@timestamp": {"type": "date"},
    "host": {"properties": {"name": {"type": "keyword"}}},
    "event": {"properties": {"code": {"type": "keyword"},
                             "dataset": {"type": "keyword"},
                             "module": {"type": "keyword"},
                             "action": {"type": "keyword"},
                             "category": {"type": "keyword"},
                             "type": {"type": "keyword"}}},
    "user": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"},
                              "domain": {"type": "keyword"}, "full_name": {"type": "keyword"}}},
    "group": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}}},
    "host": {"properties": {"name": {"type": "keyword"}, "id": {"type": "keyword"},
                            "ip": {"type": "keyword"},
                            "os": {"properties": {"type": {"type": "keyword"},
                                                  "family": {"type": "keyword"},
                                                  "name": {"type": "keyword"},
                                                  "version": {"type": "keyword"},
                                                  "platform": {"type": "keyword"}}}}},
    "data_stream": {"properties": {"dataset": {"type": "keyword"},
                                   "namespace": {"type": "keyword"},
                                   "type": {"type": "keyword"}}},
    "agent": {"properties": {"id": {"type": "keyword"}, "type": {"type": "keyword"},
                             "version": {"type": "keyword"}, "name": {"type": "keyword"}}},
    "message": {"type": "text"},
    "ecs": {"properties": {"version": {"type": "keyword"}}},
    "winlog": {"properties": {"event_id": {"type": "keyword"}}},
    "process": {"properties": {
        "name": {"type": "keyword"}, "executable": {"type": "keyword"},
        "command_line": {"type": "keyword"}, "pid": {"type": "long"},
        "entity_id": {"type": "keyword"}, "args": {"type": "keyword"},
        "args_count": {"type": "long"}, "working_directory": {"type": "keyword"},
        "parent": {"properties": {"pid": {"type": "keyword"},
                                  "entity_id": {"type": "keyword"},
                                  "executable": {"type": "keyword"},
                                  "name": {"type": "keyword"}}}}},
    "data_origin": {"type": "keyword"},
    "synthetic": {"type": "object", "enabled": False},
}}

KW = {"type": "keyword"}
TEXT_KW = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}}
NDR_MAPPING = {"properties": {
    "timestamp": {"type": "date", "format": "strict_date_optional_time||epoch_millis||yyyy-MM-dd HH:mm:ss||date_optional_time"},
    "@timestamp": {"type": "date", "format": "strict_date_optional_time||epoch_millis||yyyy-MM-dd HH:mm:ss||date_optional_time"},
    "event_type": TEXT_KW, "proto": KW,
    "src_ip": TEXT_KW, "dest_ip": TEXT_KW,
    "src_port": {"type": "long"}, "dest_port": {"type": "long"},
    "url": KW, "hostname": KW, "method": KW, "user_agent": KW, "status": {"type": "long"},
    "alert": {"properties": {"signature": KW, "signature_id": {"type": "long"},
                             "severity": {"type": "long"}, "category": KW, "action": KW}},
    "http": {"properties": {"hostname": KW, "url": KW, "http_method": KW,
                            "http_user_agent": KW, "status_code": {"type": "long"}}},
    "flow": {"properties": {"src_ip": TEXT_KW, "dest_ip": TEXT_KW}},
}}


def load(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


def ensure_index(es, index, mapping):
    if es.indices.exists(index=index):
        return "exists"
    es.indices.create(index=index, mappings=mapping)
    return "created"


def bulk_create(es, index, docs, id_fn):
    actions = [{"_op_type": "create", "_index": index, "_id": id_fn(doc), "_source": doc}
               for doc in docs]
    if not actions:
        return 0, 0
    actions = actions[:]  # keep order
    ok, errors = helpers.bulk(es, actions, refresh=False, raise_on_error=False)
    errors = [e for e in (errors or []) if (e.get("create", {}).get("error", {}) or {}).get("type") != "version_conflict_engine_exception"]
    if errors:
        reason = (errors[0].get("create", {}) or {}).get("error", {})
        print(f"  [warn] {index}: {len(errors)} rejected, first reason: {reason.get('type')} {reason.get('reason', '')[:120]}")
    return ok, len(errors)


def main() -> int:
    manifest_path = BUNDLE / "manifest.json.gz"
    if not manifest_path.exists():
        print(f"no bundle at {BUNDLE}: run export_lab_bundle.py first")
        return 1
    manifest = load(manifest_path)
    if not ES_PASS:
        print("[note] ES_PASS is empty: fine if Elasticsearch has security disabled")
    es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS), request_timeout=60)

    cases = load(BUNDLE / "cases.json.gz").get("cases", [])
    # Imported case documents can carry stale severity/risk from an older
    # export. Recompute from the behaviours that ship in the same bundle so a
    # fresh import cannot reintroduce the inconsistency.
    for case in cases:
        cid = case.get("case_id")
        beh_path = BUNDLE / "behaviors" / f"{cid}.json.gz"
        if not beh_path.exists():
            print(f"  [warn] {cid}: no behaviour file, keeping imported case fields")
            continue
        behaviours = load(beh_path).get("behaviors", [])
        if behaviours:
            aggregate = compute_aggregate(behaviours)
            case.update(aggregate)
            print(f"  {cid}: recomputed {aggregate['highest_severity']} / risk {aggregate['risk_score']}")
        else:
            print(f"  [warn] {cid}: empty behaviour file, keeping imported case fields")
    actions = load(BUNDLE / "actions.json.gz").get("actions", [])
    ok, err = bulk_create(es, "lynx-cases", cases, lambda d: d["case_id"])
    print(f"cases: {ok} written, {err} already present")
    ok, err = bulk_create(es, "lynx-actions", actions,
                          lambda d: hashlib.md5(json.dumps(d, sort_keys=True).encode()).hexdigest()[:20])
    print(f"actions: {ok} written, {err} already present")

    print(f"{RAW_INDEX}: {ensure_index(es, RAW_INDEX, RAW_MAPPING)}")
    print(f"{NDR_INDEX}: {ensure_index(es, NDR_INDEX, NDR_MAPPING)}")

    total_beh = total_raw = total_ndr = 0
    for entry in manifest.get("cases", []):
        cid = entry["case_id"]
        beh_path = BUNDLE / "behaviors" / f"{cid}.json.gz"
        if beh_path.exists():
            behaviours = load(beh_path).get("behaviors", [])
            ok, err = bulk_create(es, "lynx-behaviors", behaviours, lambda d: d.get("behavior_id"))
            total_beh += ok
        raw_path = BUNDLE / "raw" / f"{cid}.json.gz"
        if raw_path.exists():
            raw_docs = [d["_source"] for d in load(raw_path).get("docs", []) if d.get("_source")]
            ok, err = bulk_create(es, RAW_INDEX, raw_docs,
                                  lambda d: "raw-" + hashlib.md5(json.dumps(d, sort_keys=True).encode()).hexdigest()[:20])
            total_raw += ok
        ndr_path = BUNDLE / "ndr" / f"{cid}.json.gz"
        if ndr_path.exists():
            ndr_docs = [d["_source"] for d in load(ndr_path).get("docs", []) if d.get("_source")]
            ok, err = bulk_create(es, NDR_INDEX, ndr_docs,
                                  lambda d: "ndr-" + hashlib.md5(json.dumps(d, sort_keys=True).encode()).hexdigest()[:20])
            total_ndr += ok
        print(f"  {cid}: raw +{len(raw_docs) if raw_path.exists() else 0}, ndr +{len(ndr_docs) if ndr_path.exists() else 0}")

    es.indices.refresh(index="lynx-cases,lynx-behaviors,lynx-actions,lynx-raw-evidence,filebeat-lynx-archive")
    print(f"done: behaviours {total_beh}, raw {total_raw}, ndr {total_ndr}")
    print("Now start the console: every case tab has its raw data.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
