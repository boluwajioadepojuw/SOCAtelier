#!/usr/bin/env python3
"""Import the replayable Lynx datasets into a fresh Elasticsearch.

Usage:
    ES_PASS='<elastic password>' python3 import_datasets.py
"""
import json
import os
import sys
from pathlib import Path

from elasticsearch import Elasticsearch, helpers

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")
if not ES_PASS:
    print("[note] ES_PASS is empty: fine if Elasticsearch has security disabled")

es = Elasticsearch(ES_URL, basic_auth=(ES_USER, ES_PASS), request_timeout=30)
datasets = Path(__file__).resolve().parent.parent.parent / "datasets"


def load(path: Path, key: str, index: str, id_field: str) -> None:
    data = json.loads(path.read_text())
    items = data.get(key, [])
    for item in items:
        # provenance marker: these cases come from the archived replay datasets
        item.setdefault("data_origin", "replay")
    actions = [
        # create, not index: re-running the importer must never overwrite a case
        # that already carries decisions (status, notes, ticket, classification)
        {"_op_type": "create", "_index": index, "_id": item[id_field], "_source": item}
        for item in items
    ]
    ok, errors = helpers.bulk(es, actions, refresh=True, raise_on_error=False)
    print(f"{path.name}: {ok} docs into {index}" + (f" ({len(errors)} errors)" if errors else ""))


def load_no_id(path: Path, key: str, index: str) -> None:
    data = json.loads(path.read_text())
    items = data.get(key, [])
    actions = [{"_op_type": "create", "_index": index, "_source": item} for item in items]
    ok, errors = helpers.bulk(es, actions, refresh=True, raise_on_error=False)
    print(f"{path.name}: {ok} docs into {index}" + (f" ({len(errors)} errors)" if errors else ""))


load(datasets / "lynx-cases-2026-06-10.json", "cases", "lynx-cases", "case_id")
for f in sorted(datasets.glob("behaviors-CASE-*.json")):
    # The sanitized archives dropped the case link on each behavior.
    # The filename IS the case id: behaviors-CASE-003-<date>.json -> CASE-003.
    data = json.loads(f.read_text())
    case_id = f"{f.name.split('-')[1]}-{f.name.split('-')[2]}"
    for item in data.get("behaviors", []):
        item.setdefault("case_id", case_id)
    actions = [{"_op_type": "create", "_index": "lynx-behaviors",
                "_id": item["behavior_id"], "_source": item}
               for item in data.get("behaviors", [])]
    ok, errors = helpers.bulk(es, actions, refresh=True, raise_on_error=False)
    print(f"{f.name}: {ok} docs into lynx-behaviors (case_id={case_id})"
          + (f" ({len(errors)} errors)" if errors else ""))
load_no_id(datasets / "lynx-actions-2026-06-10.json", "actions", "lynx-actions")


def backfill_data_origin(es):
    """Mark cases that predate the provenance marker. Never touches decisions."""
    resp = es.update_by_query(index="lynx-cases", body={
        "script": {"source": "if (ctx._source.data_origin == null) { ctx._source.data_origin = 'replay'; }"},
        "query": {"bool": {"must_not": [{"exists": {"field": "data_origin"}}]}}},
        conflicts="proceed", refresh=True)
    print(f"data_origin backfilled on {resp.get('updated', 0)} case(s)")


backfill_data_origin(es)
print("Import complete. Refresh the console (http://localhost:5173).")
