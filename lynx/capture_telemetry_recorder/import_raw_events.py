#!/usr/bin/env python3
"""Import the archived raw EDR evidence into the raw-telemetry index.

Why: the replay datasets contain case and behaviour documents, but not the raw
Sysmon events. Without them the Process tree and Raw events tabs are empty,
because tree_builder reads raw EID 1 events, not behaviours. This script puts
the six evidence files shipped with the IR reports into a dedicated index
(lynx-raw-evidence) that tree_builder also queries, so the archived incidents
can show a real (if partial) tree.

Why not logs-winlog.winlog-default? On a stock Elastic cluster the logs-*
template only allows data streams, so a plain index with that name cannot be
created. lynx-raw-evidence is a normal index with explicit mappings.

Honest limits, stated in the documents themselves:
  * the evidence files carry no PIDs, so ProcessId/ParentProcessId are
    synthesised deterministically (same image -> same PID) and flagged with
    synthetic.pid = true;
  * only EID 1 documents produce tree nodes (EID 10/11/13 are evidence, not
    process creations);
  * timestamps come from the IR timelines (EVIDENCE_TIMES below). Files with no
    documented timestamp are placed at the nearest documented minute inside
    their case window, and that choice is recorded in the mapping.

Usage:
    python3 import_raw_events.py --dry-run          # show what would be written
    ES_PASS='...' python3 import_raw_events.py      # write to lynx raw index
"""
import argparse
import glob
import hashlib
import json
import os
import sys
import zlib
from pathlib import Path

from elasticsearch import Elasticsearch, helpers

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

INDEX = "lynx-raw-evidence"
HOST = "WIN-SOC-01"
DATASET = "windows.sysmon_operational"

# Documented timestamps from the IR report timelines (10/06/2026).
# IR-003's evidence file has no timestamp in the report: 17:14:05 is a
# documented minute inside CASE-004's window, and is marked as an approximation.
EVIDENCE_TIMES = {
    "IR-002-EDR-recon-eid1-raw-event.json": "2026-06-10T16:56:12.000Z",
    "IR-003-EDR-encoded-powershell-raw-event.json": "2026-06-10T17:14:05.000Z",
    "IR-004-EDR-runkey-eid13-real-event.json": "2026-06-10T16:59:30.000Z",
    "IR-004-EDR-mshta-eid1-raw-event.json": "2026-06-10T17:04:16.000Z",
    "IR-004-EDR-mshta-parentchild-raw-event.json": "2026-06-10T17:04:20.000Z",
    "IR-004-EDR-defender-tamper-eid13-raw-event.json": "2026-06-10T17:12:00.000Z",
}
APPROXIMATED = {"IR-003-EDR-encoded-powershell-raw-event.json"}


def load_evidence(path):
    """Return the _source documents stored in one evidence file. Pure."""
    text = Path(path).read_text()
    dec = json.JSONDecoder()
    out, pos = [], 0
    while pos < len(text):
        while pos < len(text) and text[pos] in " \t\n\r":
            pos += 1
        if pos >= len(text):
            break
        obj, pos = dec.raw_decode(text, pos)
        if isinstance(obj.get("hits"), dict):
            out.extend(h.get("_source", {}) for h in obj["hits"].get("hits", []))
        elif "_source" in obj:
            out.append(obj["_source"])
        else:
            out.append(obj)
    return out


def pid_for(image):
    """Stable synthetic PID for an image path. Pure."""
    return 1000 + zlib.crc32((image or "unknown").lower().encode()) % 8000


def build_documents(path):
    """Build raw-telemetry documents from one evidence file. Pure."""
    name = Path(path).name
    timestamp = EVIDENCE_TIMES.get(name)
    if not timestamp:
        raise ValueError(f"no documented timestamp for evidence file {name}")
    sources = load_evidence(path)

    # first pass: one stable PID per image, so parent links are consistent
    pids = {}
    for src in sources:
        ed = ((src.get("winlog") or {}).get("event_data") or {})
        image = ed.get("Image") or ""
        pids.setdefault(image.lower(), pid_for(image))

    docs = []
    for src in sources:
        winlog = src.setdefault("winlog", {})
        ed = winlog.setdefault("event_data", {})
        image = ed.get("Image") or ""
        parent = ed.get("ParentImage") or ""
        pid = pids.get(image.lower()) or pid_for(image)
        ppid = pids.get(parent.lower(), 0) if parent else 0
        event_code = str(winlog.get("event_id") or ed.get("EventID") or "")
        ed.setdefault("ProcessId", str(pid))
        ed.setdefault("ParentProcessId", str(ppid))

        doc = {
            "@timestamp": timestamp,
            "host": {"name": HOST},
            "event": {"code": event_code, "dataset": DATASET, "module": "sysmon"},
            "winlog": winlog,
            "process": {
                # os.path.basename does not split windows paths on linux
                "name": image.replace("\\", "/").rsplit("/", 1)[-1] if image else "",
                "executable": image,
                "command_line": ed.get("CommandLine") or "",
                "pid": pid,
                "parent": {"pid": ppid, "executable": parent},
            },
            "data_origin": "archive-evidence",
            "synthetic": {
                "pid": True,
                "reason": "archived evidence has no ProcessId; stable synthetic ids",
                "timestamp_approximated": name in APPROXIMATED,
            },
            "_evidence_file": name,
        }
        key = f"{timestamp}{image}{doc['process']['command_line']}{event_code}"
        doc["_id"] = "raw-" + hashlib.md5(key.encode()).hexdigest()[:20]
        docs.append(doc)
    return docs


def index_mapping():
    """Mapping so the tree builder's term queries work (host.name/event.code keyword)."""
    return {
        "properties": {
            "@timestamp": {"type": "date"},
            "host": {"properties": {"name": {"type": "keyword"}}},
            "event": {"properties": {"code": {"type": "keyword"},
                                     "dataset": {"type": "keyword"},
                                     "module": {"type": "keyword"}}},
            "winlog": {"properties": {
                "event_id": {"type": "keyword"},
                "event_data": {"properties": {
                    "Image": {"type": "keyword"},
                    "CommandLine": {"type": "keyword"},
                    "ParentImage": {"type": "keyword"},
                    "ProcessId": {"type": "keyword"},
                    "ParentProcessId": {"type": "keyword"},
                    "TargetObject": {"type": "keyword"},
                    "TargetFilename": {"type": "keyword"},
                }},
            }},
            "process": {"properties": {
                "name": {"type": "keyword"},
                "executable": {"type": "keyword"},
                "command_line": {"type": "keyword"},
                "pid": {"type": "long"},
                "parent": {"properties": {"pid": {"type": "long"},
                                          "executable": {"type": "keyword"}}},
            }},
            "data_origin": {"type": "keyword"},
            "synthetic": {"type": "object", "enabled": False},
            "_evidence_file": {"type": "keyword"},
        }
    }


def ensure_index(es, index=INDEX):
    """Create the raw index with explicit mappings. Returns 'created' or 'exists'."""
    if es.indices.exists(index=index):
        return "exists"
    es.indices.create(index=index, mappings=index_mapping())
    return "created"


def find_evidence_files():
    base = Path(__file__).resolve().parent.parent.parent / "investigation-reports"
    return sorted(glob.glob(str(base / "IR-*" / "raw-events" / "*.json")))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="print the documents instead of writing to Elasticsearch")
    args = ap.parse_args()

    files = find_evidence_files()
    if not files:
        print("no evidence files found under investigation-reports/*/raw-events/")
        return 1

    all_docs = []
    for path in files:
        docs = build_documents(path)
        all_docs.extend(docs)
        print(f"{Path(path).name}: {len(docs)} doc(s)")

    print(f"total: {len(all_docs)} document(s) -> index {INDEX}")

    if args.dry_run:
        print(json.dumps(all_docs, indent=2)[:4000])
        return 0

    if not ES_PASS:
        print("[note] ES_PASS is empty: fine if Elasticsearch has security disabled")
    es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS), request_timeout=30)
    print(f"index {INDEX}: {ensure_index(es)}")
    actions = [{"_index": INDEX, "_id": d.pop("_id"), "_source": d} for d in all_docs]
    ok, errors = helpers.bulk(es, actions, refresh=True, raise_on_error=False)
    print(f"written: {ok} doc(s)" + (f" ({len(errors)} errors)" if errors else ""))
    print("Process tree is now available for behaviours within +/-15 min of these timestamps.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
