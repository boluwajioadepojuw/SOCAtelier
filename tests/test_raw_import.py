"""Archived raw-evidence importer: pure document building."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lynx" / "capture_telemetry_recorder"))

import import_raw_events as imp  # noqa: E402

EVIDENCE = ROOT / "investigation-reports" / "IR-004" / "raw-events"


def test_all_six_evidence_files_have_a_documented_timestamp():
    files = imp.find_evidence_files()
    assert len(files) == 6
    for path in files:
        docs = imp.build_documents(path)
        assert docs, path
        for doc in docs:
            assert doc["@timestamp"].startswith("2026-06-10T")


def test_parent_child_file_builds_a_linked_pair():
    docs = imp.build_documents(EVIDENCE / "IR-004-EDR-mshta-parentchild-raw-event.json")
    assert len(docs) == 2
    by_name = {d["process"]["name"].lower(): d for d in docs}
    cmd = by_name["cmd.exe"]
    mshta = by_name["mshta.exe"]
    assert cmd["process"]["parent"]["pid"] == mshta["process"]["pid"]
    assert cmd["@timestamp"] == "2026-06-10T17:04:20.000Z"


def test_documents_are_tree_builder_shaped():
    docs = imp.build_documents(EVIDENCE / "IR-004-EDR-mshta-parentchild-raw-event.json")
    for doc in docs:
        assert doc["host"]["name"] == "WIN-SOC-01"
        assert doc["event"]["code"] == "1"
        ed = doc["winlog"]["event_data"]
        # the tree builder reads these exact winlog fields
        assert ed["ProcessId"] and ed["ParentProcessId"]
        assert doc["process"]["executable"]


def test_runkey_evidence_keeps_event_code_13_and_target():
    docs = imp.build_documents(EVIDENCE / "IR-004-EDR-runkey-eid13-real-event.json")
    doc = docs[0]
    assert doc["event"]["code"] == "13"
    assert "CurrentVersion" in doc["winlog"]["event_data"]["TargetObject"]
    assert doc["@timestamp"] == "2026-06-10T16:59:30.000Z"


def test_ids_are_deterministic_and_synthetic_pids_flagged():
    a = imp.build_documents(EVIDENCE / "IR-004-EDR-mshta-eid1-raw-event.json")
    b = imp.build_documents(EVIDENCE / "IR-004-EDR-mshta-eid1-raw-event.json")
    assert [d["_id"] for d in a] == [d["_id"] for d in b]
    assert a[0]["synthetic"]["pid"] is True


def test_same_image_gets_same_synthetic_pid():
    assert imp.pid_for(r"C:\Windows\System32\mshta.exe") == imp.pid_for(r"C:\windows\system32\MSHTA.EXE")


def test_index_mapping_keeps_tree_filter_fields_as_keyword():
    props = imp.index_mapping()["properties"]
    assert props["host"]["properties"]["name"]["type"] == "keyword"
    assert props["event"]["properties"]["code"]["type"] == "keyword"
    assert props["@timestamp"]["type"] == "date"
