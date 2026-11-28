"""
server.py - Lynx FastAPI Backend

Routes:
- GET /api/cases                        - all cases sorted by risk_score desc
- GET /api/cases/{case_id}/behaviors    - behaviors for a case (used by timeline)
- GET /api/cases/{case_id}/summary      - generate/return cached LLM case summary (4.5)
- GET /api/behaviors/{behavior_id}      - single behavior + parent case context
- GET /api/behaviors/{behavior_id}/process_tree  - adjacency JSON from raw Sysmon EID 1
- GET /api/behaviors/{behavior_id}/network_context - CL-1: Suricata cross-layer correlation
- PATCH /api/behaviors/{behavior_id}/status      - update behavior status
- GET /api/actions                      - analyst action audit trail
- POST /api/actions                     - write analyst action
- GET /api/hunt/templates               - list all hunt templates (metadata only)
- POST /api/hunt                        - execute a hunt template
- POST /api/hunt/raw_esql               - execute raw ES|QL (used by Create Behavior flow)
- POST /api/hunt/create_behavior        - create behavior doc from hunt result row (4.11)
- POST /api/hunt/copilot               - LLM interpretation of hunt results (4.10)
- POST /api/brief                       - generate LLM briefing for a behavior
- GET /api/brief/{behavior_id}          - fetch cached briefing from lynx-briefings

Run:
    python -m uvicorn app:app --host 0.0.0.0 --port 8000
"""

import json
import os
import re
import sys
_LYNX_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _sub in ("tree_process_tree_builder", "hunt_templates", "phishing_analyzer",
             "quality", "bridge_osticket_ticket_automation"):
    sys.path.insert(0, os.path.join(_LYNX_DIR, _sub))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from elasticsearch import Elasticsearch
from datetime import datetime, timezone, timedelta

from case_workflow import (
    CLOSURE_OUTCOMES, IMPACT_LEVELS, PLAYBOOKS, SHIFT_SEGMENTS, TICKET_CATEGORIES,
    URGENCY_LEVELS, action_for_status, build_escalation_pack, build_handover,
    case_context, compute_priority, current_shift_segment, load_assets, playbook_for, proposed_priority, shift_id_for,
    ticket_gate, validate_classification, validate_closure, validate_transition,
)

ES_URL  = os.environ.get("ES_URL",  "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")

es = Elasticsearch(
    ES_URL,
    basic_auth=(ES_USER, ES_PASS),
    request_timeout=30
)

# Linux VM address on the lab network — used by the Linux branch of
# network_context (the Windows branch filters on VICTIM_IP instead).
# Both are environment-overridable so the console is not tied to one lab layout.
LINUX_VICTIM_IP = os.environ.get("LINUX_VICTIM_IP", "192.168.56.102")

# Lab asset inventory: the queue needs business context, not only detector
# risk. A missing file yields an empty inventory (unknown hosts = low trust).
ASSETS = load_assets(os.path.join(_LYNX_DIR, "assets.json"))

# Operations content served to the console: procedures and the triage method.
_REPO_ROOT = os.path.dirname(_LYNX_DIR)
OPERATIONS_DIR = os.path.join(_REPO_ROOT, "operations")
PLAYBOOK_DIR = os.path.join(OPERATIONS_DIR, "playbooks")

app = FastAPI(title="Lynx SOC Console")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# GET /api/cases
# ---------------------------------------------------------------------------
@app.get("/api/cases")
async def get_cases():
    """All cases sorted by risk_score descending."""
    try:
        resp = es.search(
            index="lynx-cases",
            body={
                "size": 100,
                "sort": [{"risk_score": {"order": "desc"}}],
                "_source": [
                    "case_id", "status", "behavior_count",
                    "grouped_by", "blast_radius", "highest_severity", "severity",
                    "tactics_seen", "risk_score", "case_summary", "created_at",
                    "osticket_ticket_id", "assignee", "closure_outcome",
                    "closure_note", "escalated_at", "triage_notes",
                    "ticket_category", "impact", "urgency", "priority",
                    "priority_target_minutes", "ticket_system", "ticket_opened_at",
                    "data_origin"
                ]
            }
        )
        cases = [hit["_source"] for hit in resp["hits"]["hits"]]
        # Priority = detection risk x asset criticality (case_workflow).
        enriched = [case_context(c, ASSETS) for c in cases]
        enriched.sort(key=lambda c: (c.get("priority_score", 0), c.get("risk_score", 0)), reverse=True)
        return {"ok": True, "cases": enriched}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# GET /api/cases/{case_id}/behaviors
# Used by Screen 2 Panel A (timeline strip) — separate call from behavior context
# ---------------------------------------------------------------------------
@app.get("/api/cases/{case_id}/behaviors")
async def get_case_behaviors(case_id: str):
    """
    All behaviors for a case, sorted by timestamp ascending.
    Frontend calls this separately to build the timeline strip.

    Size cap covers the biggest live case (CASE-014 = 4821 behaviors). The
    old 1000 cap truncated large cases, so tree-node clicks on processes
    detected later in the campaign (nmap, whoami at 09:46+ vs the 1000th
    doc at 09:37) could never match a behavior record.
    """
    try:
        resp = es.search(
            index="lynx-behaviors",
            body={
                "size": 10000,
                "query": {"term": {"case_id.keyword": case_id}},
                "sort": [{"timestamp": {"order": "asc"}}],
                "_source": [
                    "behavior_id", "timestamp", "host", "image",
                    "command_line", "tactic", "mitre_technique",
                    "description", "severity", "status",
                    "confidence", "behavior_class", "fire_reasons",
                    "pid", "user", "profile", "priority_score"
                ]
            }
        )
        behaviors = [hit["_source"] for hit in resp["hits"]["hits"]]
        return {"ok": True, "behaviors": behaviors}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# GET /api/cases/{case_id}/summary
# Generate 1-2 sentence LLM summary for a case card (task 4.5)
# Uses case metadata only — no behavior fetch needed. Caches result in ES.
# ---------------------------------------------------------------------------
@app.get("/api/cases/{case_id}/summary")
async def get_case_summary(case_id: str):
    """
    Generate or return cached 1-2 sentence case summary for Screen 1 card.
    Uses case metadata (tactics, severity, count) — fast, no behavior fetch.
    """
    import httpx

    # Fetch case doc
    try:
        resp = es.search(
            index="lynx-cases",
            body={
                "size": 1,
                "query": {"term": {"case_id.keyword": case_id}},
                "_source": [
                    "case_id", "tactics_seen", "highest_severity",
                    "behavior_count", "blast_radius", "grouped_by",
                    "risk_score", "case_summary"
                ]
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            return {"ok": False, "error": f"Case {case_id} not found"}
        c = hits[0]["_source"]
    except Exception as e:
        return {"ok": False, "error": str(e)}

    # Return cached summary if already generated
    if c.get("case_summary") and len(c["case_summary"]) > 10:
        return {"ok": True, "summary": c["case_summary"], "cached": True}

    # Build prompt from case metadata only
    tactics  = ", ".join(c.get("tactics_seen", []))
    severity = c.get("highest_severity", "unknown")
    count    = c.get("behavior_count", 0)
    host     = c.get("grouped_by", {}).get("shared_host", "unknown host")
    window   = c.get("grouped_by", {}).get("time_window", "unknown window")

    prompt = f"""You are a SOC analyst assistant. Write exactly 1-2 sentences summarizing this security case for a triage queue. Be specific and direct. No fluff.

Case data:
- Host: {host}
- Time window: {window}
- Tactics observed: {tactics}
- Highest severity: {severity}
- Total behaviors: {count}

Write 1-2 sentences only. Start with what happened, end with why it matters. No bullet points. No headers. No preamble."""

    try:
        async with httpx.AsyncClient(timeout=20) as client:
            r = await client.post(
                "http://localhost:11434/api/chat",
                json={
                    "model":    "qwen2.5:7b",
                    "stream":   False,
                    "messages": [{"role": "user", "content": prompt}]
                }
            )
            r.raise_for_status()
            summary = r.json()["message"]["content"].strip()
    except Exception:
        # Offline fallback: deterministic summary from case metadata (no LLM needed)
        summary = (
            f"{host}: {count} suspicious behaviors in the {window} window across "
            f"{tactics or 'multiple tactics'}, highest severity {severity}. "
            f"Worth a look in the queue."
        )

    # Write back to case doc so next load is instant (cached)
    try:
        es.update_by_query(
            index="lynx-cases",
            body={
                "script": {
                    "source": "ctx._source.case_summary = params.summary",
                    "params": {"summary": summary}
                },
                "query": {"term": {"case_id.keyword": case_id}}
            }
        )
    except Exception:
        pass  # non-fatal — still return the summary

    return {"ok": True, "summary": summary, "cached": False}


# ---------------------------------------------------------------------------
# GET /api/behaviors/{behavior_id}
# Primary context load for Screen 2
# ---------------------------------------------------------------------------
@app.get("/api/behaviors/{behavior_id}")
async def get_behavior(behavior_id: str):
    """
    Single behavior + parent case metadata.

    Frontend uses this for:
    - behavior detail (tactic, severity, image, command_line, timestamp, host)
    - case_id to make the separate /api/cases/{id}/behaviors call for timeline

    NOTE: Process tree comes from /api/behaviors/{id}/process_tree
    Raw Sysmon logs are the source for tree, not lynx-behaviors.
    """
    try:
        resp = es.search(
            index="lynx-behaviors",
            body={
                "size": 1,
                "query": {"term": {"behavior_id.keyword": behavior_id}}
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            raise HTTPException(status_code=404, detail=f"Behavior {behavior_id} not found")

        behavior = hits[0]["_source"]

        # Fetch parent case — skip if NOISE (no real case document exists)
        case = None
        case_id = behavior.get("case_id")
        if case_id and case_id != "NOISE":
            case_resp = es.search(
                index="lynx-cases",
                body={
                    "size": 1,
                    "query": {"term": {"case_id.keyword": case_id}},
                    "_source": [
                        "case_id", "status", "behavior_count", "grouped_by",
                        "blast_radius", "highest_severity", "tactics_seen",
                        "risk_score", "case_summary", "created_at"
                    ]
                }
            )
            case_hits = case_resp["hits"]["hits"]
            if case_hits:
                case = case_hits[0]["_source"]

        return {"ok": True, "behavior": behavior, "case": case}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# GET /api/behaviors/{behavior_id}/process_tree
# Queries raw Sysmon EID 1 — NOT lynx-behaviors
# Source: logs-winlog.winlog-default
# ---------------------------------------------------------------------------
@app.get("/api/behaviors/{behavior_id}/process_tree")
async def get_process_tree(behavior_id: str, ts: str = ""):
    """
    Build process tree for a behavior.

    Flow:
    1. Fetch behavior to get timestamp + host
    2. Query raw Sysmon EID 1 in +-15min window on that host
    3. Build adjacency JSON (nodes + links)
    4. Score nodes: grey=normal, orange=suspicious, red=malicious

    ts (optional): the selected behavior's timestamp. The detector can emit
    several docs sharing one behavior_id (id collision on re-runs), so a
    plain term lookup returned an arbitrary duplicate and the tree got built
    around the wrong window. When ts is given, pick the doc closest to it.
    """
    from tree_builder import build_process_tree, build_linux_process_tree

    # Step 1 — get timestamp + host + platform from behavior doc
    try:
        resp = es.search(
            index="lynx-behaviors",
            body={
                "size": 50,
                "query": {"term": {"behavior_id.keyword": behavior_id}},
                "_source": ["timestamp", "host", "image", "platform"]
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            # fallback: a case id was passed — resolve to the case's first behavior
            case_resp = es.search(
                index="lynx-behaviors",
                body={
                    "size": 1,
                    "query": {"term": {"case_id.keyword": behavior_id}},
                    "_source": ["timestamp", "host", "image", "platform"],
                    "sort": [{"timestamp": "asc"}]
                }
            )
            case_hits = case_resp["hits"]["hits"]
            if not case_hits:
                raise HTTPException(status_code=404, detail=f"Behavior {behavior_id} not found")
            hits = case_hits

        if ts and len(hits) > 1:
            # Duplicate behavior_ids: choose the doc whose timestamp is
            # closest to the one the frontend selected.
            def _dist(hit) -> float:
                try:
                    a = datetime.fromisoformat(
                        hit["_source"].get("timestamp", "").replace("Z", "+00:00"))
                    b = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    return abs((a - b).total_seconds())
                except Exception:
                    return float("inf")
            hits.sort(key=_dist)

        src       = hits[0]["_source"]
        timestamp = src.get("timestamp")
        host      = src.get("host")
        image     = src.get("image")  # for behavior_pid identification in tree
        platform  = src.get("platform", "windows")

        if not timestamp or not host:
            raise HTTPException(status_code=422, detail="Behavior missing timestamp or host")

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    # Step 2 — build tree from raw logs, source depends on platform
    try:
        if platform == "linux":
            tree = build_linux_process_tree(
                behavior_id=behavior_id,
                timestamp=timestamp,
                host=host,
                behavior_image=image
            )
        else:
            tree = build_process_tree(
                behavior_id=behavior_id,
                timestamp=timestamp,
                host=host,
                behavior_image=image
            )
        return {"ok": True, **tree}

    except Exception as e:
        # Raw-event indices can legitimately be absent (archived replay, fresh
        # cluster). Return the locked empty-tree contract with a reason so the
        # console shows "no lineage available" instead of a broken panel.
        return {"ok": True, "nodes": [], "edges": [], "root": None,
                "node_count": 0, "behavior_pid": None,
                "window": {"start": None, "end": None},
                "available": False,
                "reason": f"raw telemetry unavailable: {e}"}


# ---------------------------------------------------------------------------
# GET /api/behaviors/{behavior_id}/network_context
# CL-1 — Cross-layer correlation: Sysmon behavior + Suricata NDR
#
# Field facts (confirmed 2026-06-10 against filebeat-*):
#   - Suricata EVE is ingested raw (module not loaded), fields are FLAT not nested
#   - IP fields:  src_ip.keyword, dest_ip.keyword, flow.src_ip.keyword, flow.dest_ip.keyword
#   - Time field: timestamp (Suricata event time, mapped as date) — NOT @timestamp (ingest time)
#   - Event types present: alert, http, fileinfo
#   - Alert fields: alert.signature, alert.signature_id, alert.severity, alert.category
#   - Victim IP filter: 10.77.20.10 (WIN-SOC-01) via src/dest, not host.name
#   - Window: +-15min around behavior timestamp (consistent with tree_builder.py)
#   - Index: filebeat-* (old indices have broken text mappings, query still works on new)
#   - Empty result is valid data: return has_network_data=False, never raise error
# ---------------------------------------------------------------------------
@app.get("/api/behaviors/{behavior_id}/network_context")
async def get_network_context(behavior_id: str):
    """
    Cross-layer correlation for a behavior."""

    # Step 1: fetch behavior timestamp + host
    try:
        # The frontend sends the ES document _id. Some archived imports carry
        # a garbled behavior_id FIELD, so resolve by _id first, then by field.
        resp = es.search(
            index="lynx-behaviors",
            body={
                "size": 1,
                "query": {"ids": {"values": [behavior_id]}},
                "_source": ["timestamp", "host", "platform"]
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            resp = es.search(
                index="lynx-behaviors",
                body={
                    "size": 1,
                    "query": {"term": {"behavior_id.keyword": behavior_id}},
                    "_source": ["timestamp", "host", "platform"]
                }
            )
            hits = resp["hits"]["hits"]
        if not hits:
            # fallback: a case id was passed — resolve to the case's first behavior
            case_resp = es.search(
                index="lynx-behaviors",
                body={
                    "size": 1,
                    "query": {"term": {"case_id.keyword": behavior_id}},
                    "_source": ["timestamp", "host", "platform"],
                    "sort": [{"timestamp": "asc"}]
                }
            )
            case_hits = case_resp["hits"]["hits"]
            if not case_hits:
                raise HTTPException(status_code=404, detail=f"Behavior {behavior_id} not found")
            hits = case_hits

        src = hits[0]["_source"]
        behavior_ts = src.get("timestamp")
        if not behavior_ts:
            raise HTTPException(status_code=422, detail="Behavior missing timestamp")
        platform = src.get("platform", "windows")

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    # Step 2: build +-15min window around behavior timestamp
    try:
        # Parse ISO timestamp — handle both Z and +00:00 suffixes
        ts_clean = behavior_ts.replace("Z", "+00:00")
        center   = datetime.fromisoformat(ts_clean)
        start_ts = (center - timedelta(minutes=15)).isoformat()
        end_ts   = (center + timedelta(minutes=15)).isoformat()
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Could not parse behavior timestamp: {str(e)}")

    # Step 3: query Suricata data from filebeat-*
    # use the suricata timestamp field (event time), not the ingest time
    # more than one lab network over time, so this is a list
    VICTIM_IPS = [ip.strip() for ip in os.environ.get(
        "VICTIM_IP", "10.77.20.10,192.168.56.101").split(",") if ip.strip()]

    if platform == "linux":
        try:
            lin_resp = es.search(
                index="logs-endpoint.events.network-*",
                body={
                    "size": 200,
                    "query": {
                        "bool": {
                            "must": [{"term": {"host.name": src.get("host")}}],
                            "filter": [{"range": {"@timestamp": {"gte": start_ts, "lte": end_ts}}}],
                        }
                    },
                    "sort": [{"@timestamp": {"order": "asc"}}],
                    "_source": ["@timestamp", "source", "destination", "process.name", "event.action"],
                }
            )
        except Exception:
            lin_resp = {"hits": {"hits": []}}
        alerts = []
        network_events = []
        unique_ips = set()
        for h in lin_resp["hits"]["hits"]:
            s = h["_source"]
            dest = s.get("destination", {}) or {}
            source = s.get("source", {}) or {}
            destip = dest.get("ip", "0.0.0.0")
            if destip in ("0.0.0.0", "127.0.0.1", "::1"):
                continue  # loopback is not ndr evidence
            if destip:
                unique_ips.add(destip)
            network_events.append({
                "timestamp": s.get("@timestamp"),
                "event_type": "netflow",
                "src_ip": source.get("ip", "0.0.0.0"),
                "dest_ip": destip,
                "src_port": source.get("port") or None,
                "dest_port": dest.get("port") or None,
                "proto": "TCP",
                "process_name": (s.get("process") or {}).get("name", ""),
            })
        # also check suricata for the linux vm, it has its own ip on the lab net
        try:
            lin_ndr = es.search(
                index="filebeat-*",
                body={
                    "size": 200,
                    "track_total_hits": True,
                    "query": {
                        "bool": {
                            "should": [
                                {"term": {"src_ip.keyword": LINUX_VICTIM_IP}},
                                {"term": {"dest_ip.keyword": LINUX_VICTIM_IP}},
                                {"term": {"flow.src_ip.keyword": LINUX_VICTIM_IP}},
                                {"term": {"flow.dest_ip.keyword": LINUX_VICTIM_IP}}
                            ],
                            "minimum_should_match": 1,
                            "filter": [{"range": {"timestamp": {"gte": start_ts, "lte": end_ts}}}]
                        }
                    },
                    "sort": [{"timestamp": {"order": "asc"}}],
                    "_source": ["timestamp", "event_type", "src_ip", "dest_ip", "src_port", "dest_port",
                                "alert.signature", "alert.signature_id", "alert.severity", "alert.category",
                                "http.url", "http.method", "http.status", "http.hostname"]
                }
            )
            for h in lin_ndr["hits"]["hits"]:
                s = h["_source"]
                if s.get("event_type") == "alert":
                    alerts.append({
                        "timestamp": s.get("timestamp"),
                        "signature": (s.get("alert") or {}).get("signature", ""),
                        "signature_id": (s.get("alert") or {}).get("signature_id"),
                        "severity": (s.get("alert") or {}).get("severity"),
                        "src_ip": s.get("src_ip"),
                        "dest_ip": s.get("dest_ip"),
                        "dest_port": s.get("dest_port"),
                    })
                elif s.get("event_type") in ("http", "flow"):
                    _flow = s.get("flow") or {}
                    network_events.append({
                        "timestamp": s.get("timestamp"),
                        "event_type": s.get("event_type"),
                        "src_ip": s.get("src_ip") or _flow.get("src_ip"),
                        "dest_ip": s.get("dest_ip") or _flow.get("dest_ip"),
                        "src_port": s.get("src_port") or _flow.get("src_port"),
                        "dest_port": s.get("dest_port") or _flow.get("dest_port"),
                        "http": s.get("http"),
                    })
        except Exception:
            pass
        return {"ok": True, "has_network_data": bool(network_events) or bool(alerts),
                "network_events": network_events, "alerts": alerts,
                "summary": {"returned": len(network_events) + len(alerts), "total_hits": len(network_events) + len(alerts),
                            "alert_count": len(alerts), "network_event_count": len(network_events),
                            "unique_ips": sorted(unique_ips)},
                "window": {"start": start_ts, "end": end_ts}}

    try:
        ndr_resp = es.search(
            index="filebeat-*",
            body={
                "size": 200,
                "track_total_hits": True,
                "query": {
                    "bool": {
                        "should": [
                            *[{"term": {"src_ip.keyword":       ip}} for ip in VICTIM_IPS],
                            *[{"term": {"dest_ip.keyword":      ip}} for ip in VICTIM_IPS],
                            *[{"term": {"flow.src_ip.keyword":  ip}} for ip in VICTIM_IPS],
                            *[{"term": {"flow.dest_ip.keyword": ip}} for ip in VICTIM_IPS]
                        ],
                        "minimum_should_match": 1,
                        "filter": [
                            {
                                "range": {
                                    "timestamp": {
                                        "gte": start_ts,
                                        "lte": end_ts
                                    }
                                }
                            },
                            {
                                "terms": {
                                    "event_type.keyword": ["alert", "http", "fileinfo", "flow"]
                                }
                            }
                        ]
                    }
                },
                "sort": [{"timestamp": {"order": "asc"}}],
                "_source": [
                    "timestamp", "event_type",
                    "src_ip", "dest_ip", "src_port", "dest_port",
                    "proto", "flow",
                    "alert.signature", "alert.signature_id",
                    "alert.severity", "alert.category", "alert.action",
                    "http.hostname", "http.url", "http.method",
                    "http.status", "http.http_user_agent"
                ]
            }
        )
    except Exception as e:
        # Non-fatal: old filebeat indices may error on some fields
        # Return empty rather than 500 so the UI degrades gracefully
        return {
            "ok":               True,
            "has_network_data": False,
            "network_events":   [],
            "alerts":           [],
            "summary": {
                "returned":             0,
                "total_hits":           0,
                "alert_count":          0,
                "network_event_count":  0,
                "unique_ips":           []
            },
            "window": {"start": start_ts, "end": end_ts},
            "error":  str(e)
        }

    # Step 4: separate and normalise results by event_type
    raw_hits = ndr_resp["hits"]["hits"]

    alerts         = []
    network_events = []
    unique_ips     = set()

    for h in raw_hits:
        s  = h["_source"]
        et = s.get("event_type", "")

        # Collect all non-victim IPs seen in this event.
        # The victim itself is excluded; the C2 / remote side stays, that is
        # what the panel's "victim X -> Y:port" line shows.
        VICTIM_ONLY = ("192.168.56.101", "192.168.56.102", "10.77.20.10")
        for ip_field in [s.get("dest_ip"), s.get("src_ip")]:
            if ip_field and ip_field not in VICTIM_ONLY:
                unique_ips.add(ip_field)

        if et == "alert":
            alerts.append({
                "timestamp":    s.get("timestamp"),
                "event_type":   "alert",
                "src_ip":       s.get("src_ip"),
                "dest_ip":      s.get("dest_ip"),
                "src_port":     s.get("src_port"),
                "dest_port":    s.get("dest_port"),
                "proto":        s.get("proto"),
                "signature":    s.get("alert", {}).get("signature"),
                "signature_id": s.get("alert", {}).get("signature_id"),
                "severity":     s.get("alert", {}).get("severity"),
                "category":     s.get("alert", {}).get("category"),
                "action":       s.get("alert", {}).get("action"),
            })

        elif et in ("http", "fileinfo", "flow"):
            http_obj = s.get("http", {})
            if not isinstance(http_obj, dict):
                http_obj = {}
            _dst = s.get("dest_ip") or s.get("flow", {}).get("dest_ip") or ""
            _src = s.get("src_ip") or s.get("flow", {}).get("src_ip") or ""
            # Exclude link-local multicast/broadcast chatter (mDNS, LLMNR, SSDP):
            # these are host background noise, not attack evidence.
            if _dst.startswith(("224.", "239.", "255.255.255.255", "ff0")) or \
               _src.startswith(("224.", "239.", "255.255.255.255", "ff0")):
                continue
            network_events.append({
                "timestamp":  s.get("timestamp"),
                "event_type": et,
                "src_ip":     _src,
                "dest_ip":    _dst,
                "src_port":   s.get("src_port"),
                "dest_port":  s.get("dest_port"),
                "proto":      s.get("proto"),
                "url":        http_obj.get("url"),
                "hostname":   http_obj.get("hostname"),
                "method":     http_obj.get("method"),
                "status":     http_obj.get("status"),
                "user_agent": http_obj.get("http_user_agent"),
            })

    has_data = len(alerts) > 0 or len(network_events) > 0

    return {
        "ok":               True,
        "has_network_data": has_data,
        "network_events":   network_events,
        "alerts":           alerts,
        "summary": {
            "returned":            len(raw_hits),
            "total_hits":          ndr_resp["hits"]["total"]["value"],
            "alert_count":         len(alerts),
            "network_event_count": len(network_events),
            "unique_ips":          list(unique_ips)
        },
        "window": {
            "start": start_ts,
            "end":   end_ts
        }
    }


# ---------------------------------------------------------------------------
# PATCH /api/behaviors/{behavior_id}/status
# Panel F — update behavior status in lynx-behaviors
# ---------------------------------------------------------------------------
@app.patch("/api/behaviors/{behavior_id}/status")
async def update_behavior_status(behavior_id: str, payload: dict):
    try:
        new_status = payload.get("status")
        if not new_status:
            return {"ok": False, "error": "Missing status"}

        resp = es.update_by_query(
            index="lynx-behaviors",
            body={
                "script": {
                    "source": "ctx._source.status = params.status",
                    "params": {"status": new_status}
                },
                "query": {
                    "term": {"behavior_id.keyword": behavior_id}
                }
            }
        )

        updated = resp.get("updated", 0)
        if updated == 0:
            return {"ok": False, "error": "Behavior not found or not updated"}

        # Persist the analyst note/action to the actions log (Screen 3)
        note = payload.get("note")
        if note:
            action_doc = {
                "behavior_id": behavior_id,
                "case_id": None,
                "action": new_status,
                "note": note,
                "actor": "analyst",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            try:
                src = es.get(index="lynx-behaviors", id=behavior_id)
                action_doc["case_id"] = src.get("_source", {}).get("case_id")
            except Exception:
                pass
            es.index(index="lynx-actions", document=action_doc)

        return {"ok": True}

    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---------------------------------------------------------------------------
# GET /api/behaviors/{behavior_id}/similar_cases
# Past cases where the same MITRE technique fired — pattern recognition for the L1
# ---------------------------------------------------------------------------
@app.get("/api/behaviors/{behavior_id}/similar_cases")
async def similar_cases(behavior_id: str):
    """Past cases where the same MITRE technique fired — pattern recognition for the L1."""
    # resolve the behavior (by _id first, then the field — archived imports are garbled)
    resp = es.search(index="lynx-behaviors", body={
        "size": 1, "query": {"ids": {"values": [behavior_id]}},
        "_source": ["mitre_technique", "description", "case_id"]
    })
    hits = resp["hits"]["hits"]
    if not hits:
        resp = es.search(index="lynx-behaviors", body={
            "size": 1, "query": {"term": {"behavior_id.keyword": behavior_id}},
            "_source": ["mitre_technique", "description", "case_id"]
        })
        hits = resp["hits"]["hits"]
    if not hits:
        return {"ok": True, "similar": []}
    src_ = hits[0]["_source"]
    tech = src_.get("mitre_technique") or src_.get("description")
    if not tech:
        return {"ok": True, "similar": []}
    own_case = src_.get("case_id")
    # other behaviors with the same technique, grouped by case
    resp = es.search(index="lynx-behaviors", body={
        "size": 0,
        "query": {"bool": {
            "should": [
                {"term": {"mitre_technique.keyword": tech}},
                {"term": {"description.keyword": tech}},
            ],
            "minimum_should_match": 1,
        }},
        "aggs": {
            "by_case": {"terms": {"field": "case_id.keyword", "size": 10},
                "aggs": {"latest": {"max": {"field": "timestamp"}}}}
        }
    })
    similar = []
    for b in resp.get("aggregations", {}).get("by_case", {}).get("buckets", []):
        cid = b.get("key")
        if cid and cid != own_case:
            similar.append({
                "case_id": cid,
                "count": b.get("doc_count", 0),
                "last_seen": b.get("latest", {}).get("value_as_string", ""),
            })
    return {"ok": True, "technique": tech, "similar": similar}


@app.get("/api/actions")
async def get_actions(limit: int = 200):
    """All analyst actions, newest first. Used by Screen 3 Actions Log."""
    try:
        resp = es.search(
            index="lynx-actions",
            body={
                "size": limit,
                "sort": [
                    {"timestamp":           {"order": "desc"}},
                    {"behavior_id.keyword": {"order": "desc"}}  # stable tiebreak
                ],
                "_source": [
                    "behavior_id", "case_id", "action", "note", "actor", "timestamp"
                ]
            }
        )
        actions = [hit["_source"] for hit in resp["hits"]["hits"]]
        return {
            "ok":      True,
            "actions": actions,
            "total":   resp["hits"]["total"]["value"],
            "limit":   limit,
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# POST /api/actions
# Panel F — write analyst action to lynx-actions index (audit trail)
# ---------------------------------------------------------------------------
@app.post("/api/actions")
async def create_action(payload: dict):
    try:
        # Closure actions are log-only — they do not mutate case status in ES.
        # Acceptable for current scope. Operational closure state mutation is future work.
        allowed = {"ESCALATE", "BLOCK_IP", "NOTE", "RESOLVED", "CONFIRMED_MALICIOUS", "FALSE_POSITIVE"}
        if payload.get("action") not in allowed:
            return {"ok": False, "error": f"Invalid action. Must be one of: {', '.join(sorted(allowed))}"}

        doc = {
            "behavior_id": payload.get("behavior_id"),
            "case_id":     payload.get("case_id"),
            "action":      payload.get("action"),
            "note":        payload.get("note"),
            "actor":       payload.get("actor", "analyst"),
            "timestamp":   datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

        resp = es.index(index="lynx-actions", document=doc)
        if resp.get("result") not in ("created", "updated"):
            return {"ok": False, "error": f"Unexpected ES result: {resp.get('result')}"}

        return {"ok": True}

    except Exception as e:
        return {"ok": False, "error": str(e)}




# ---------------------------------------------------------------------------
# L1 case workflow — assign, triage notes, escalate, close, open ticket.
#
# The queue records decisions, not only detections. Closing a case requires an
# outcome and a written reason; escalating requires a tier-2 handoff pack.
# ---------------------------------------------------------------------------
def _find_case(case_id):
    resp = es.search(index="lynx-cases", body={
        "size": 1, "query": {"term": {"case_id.keyword": case_id}}})
    hits = resp["hits"]["hits"]
    return hits[0]["_source"] if hits else None


def _find_case_doc(case_id):
    """Return (es_doc_id, case_source) for a case_id, or (None, None)."""
    resp = es.search(index="lynx-cases", body={
        "size": 1, "query": {"term": {"case_id.keyword": case_id}}})
    hits = resp["hits"]["hits"]
    if not hits:
        return None, None
    return hits[0]["_id"], hits[0]["_source"]


def _update_case(case_id, script, params):
    """Apply a scripted update to one case; returns the updated doc count.

    Uses the documented _id (case ids are the document ids) with retries, and
    falls back to update_by_query with conflicts=proceed for older documents
    whose _id is not the case id. Without the conflict handling a document
    written concurrently (e.g. the bridge marking a ticket) raises 409.
    """
    try:
        resp = es.update(
            index="lynx-cases", id=case_id,
            script={"source": script, "params": params},
            refresh=True, retry_on_conflict=5,
        )
        return 1 if resp.get("result") in ("updated", "created", "noop") else 0
    except Exception:
        resp = es.update_by_query(
            index="lynx-cases",
            body={"script": {"source": script, "params": params},
                  "query": {"term": {"case_id.keyword": case_id}}},
            conflicts="proceed", refresh=True,
        )
        return resp.get("updated", 0)


def _log_action(case_id, action, note=None, actor="analyst", behavior_id=None):
    """Append to the analyst audit trail. Never let a log failure break a decision."""
    try:
        es.index(index="lynx-actions", document={
            "case_id": case_id,
            "behavior_id": behavior_id,
            "action": action,
            "note": note,
            "actor": actor,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        })
    except Exception:
        pass


@app.get("/api/assets")
async def get_assets():
    """Lab asset inventory used for queue prioritisation."""
    return {"ok": True, "assets": ASSETS}


@app.post("/api/cases/{case_id}/assign")
async def assign_case(case_id: str, payload: dict):
    """Take ownership of a case (the L1 'assign to me')."""
    assignee = (payload.get("assignee") or "analyst").strip()
    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    gate_ok, gate_error = ticket_gate(case)
    if not gate_ok:
        return {"ok": False, "error": gate_error, "ticket_required": True}
    if (case.get("status") or "").upper() == "CLOSED":
        return {"ok": False, "error": "Case is closed"}
    updated = _update_case(case_id, "ctx._source.assignee = params.assignee",
                           {"assignee": assignee})
    if not updated:
        return {"ok": False, "error": "Assignee not updated"}
    _log_action(case_id, "ASSIGN", note=f"assigned to {assignee}", actor=assignee)
    return {"ok": True, "assignee": assignee}


@app.post("/api/cases/{case_id}/notes")
async def add_case_note(case_id: str, payload: dict):
    """Append a triage note to the case (what you checked, what you saw)."""
    note = (payload.get("note") or "").strip()
    if len(note) < 5:
        return {"ok": False, "error": "Note is too short"}
    actor = payload.get("actor", "analyst")
    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    gate_ok, gate_error = ticket_gate(case)
    if not gate_ok:
        return {"ok": False, "error": gate_error, "ticket_required": True}
    entry = {
        "note": note,
        "actor": actor,
        "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    updated = _update_case(case_id, (
        "if (ctx._source.triage_notes == null) { ctx._source.triage_notes = []; } "
        "ctx._source.triage_notes.add(params.entry)"), {"entry": entry})
    if not updated:
        return {"ok": False, "error": "Note not saved"}
    _log_action(case_id, "NOTE", note=note, actor=actor)
    return {"ok": True, "triage_notes": (case.get("triage_notes") or []) + [entry]}


@app.patch("/api/cases/{case_id}/status")
async def update_case_status(case_id: str, payload: dict):
    """Move a case through the lifecycle. Closing requires outcome + reason."""
    new_status = (payload.get("status") or "").upper()
    outcome = (payload.get("outcome") or "").upper() or None
    note = (payload.get("note") or "").strip()
    actor = payload.get("actor", "analyst")

    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    gate_ok, gate_error = ticket_gate(case)
    if not gate_ok:
        return {"ok": False, "error": gate_error, "ticket_required": True}
    current = (case.get("status") or "OPEN").upper()

    ok, error = validate_transition(current, new_status)
    if not ok:
        return {"ok": False, "error": error}
    if new_status == "CLOSED":
        ok, error = validate_closure(outcome, note)
        if not ok:
            return {"ok": False, "error": error,
                    "valid_outcomes": list(CLOSURE_OUTCOMES.keys())}

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if new_status == "CLOSED":
        script = ("ctx._source.status = params.status; "
                  "ctx._source.closure_outcome = params.outcome; "
                  "ctx._source.closure_note = params.note; "
                  "ctx._source.closed_at = params.now")
        params = {"status": new_status, "outcome": outcome, "note": note, "now": now}
    else:
        script = "ctx._source.status = params.status"
        params = {"status": new_status}

    updated = _update_case(case_id, script, params)
    if not updated:
        return {"ok": False, "error": "Status not updated"}

    _log_action(case_id, action_for_status(new_status, outcome), note=note or None, actor=actor)
    return {"ok": True, "status": new_status, "outcome": outcome,
            "previous_status": current}


@app.post("/api/cases/{case_id}/escalate")
async def escalate_case(case_id: str, payload: dict):
    """Escalate to tier 2 with the handoff pack the next analyst actually needs."""
    summary = payload.get("summary") or ""
    findings = payload.get("findings") or []
    ruled_out = payload.get("ruled_out") or []
    evidence = payload.get("evidence") or []
    actor = payload.get("actor", "analyst")

    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    gate_ok, gate_error = ticket_gate(case)
    if not gate_ok:
        return {"ok": False, "error": gate_error, "ticket_required": True}
    current = (case.get("status") or "OPEN").upper()
    ok, error = validate_transition(current, "ESCALATED")
    if not ok:
        return {"ok": False, "error": error}

    pack, problems = build_escalation_pack(case_id, summary, findings, ruled_out, evidence, actor)
    if problems:
        return {"ok": False, "error": "Incomplete escalation pack", "problems": problems}

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    updated = _update_case(case_id, (
        "ctx._source.status = 'ESCALATED'; "
        "ctx._source.escalation_pack = params.pack; "
        "ctx._source.escalated_at = params.now"), {"pack": pack, "now": now})
    if not updated:
        return {"ok": False, "error": "Escalation not saved"}

    _log_action(case_id, "ESCALATE", note=pack["summary"], actor=actor)
    return {"ok": True, "status": "ESCALATED", "escalation_pack": pack}


@app.post("/api/cases/{case_id}/ticket")
async def open_ticket(case_id: str):
    """Open a ticket ON ANALYST REQUEST (manual queue).

    Uses the real osTicket bridge. If osTicket is not configured/reachable, the
    analyst still gets a ticket record: a clearly labelled LOCAL ticket stored in
    lynx-tickets (system=lynx-local). Nothing is automatic either way.
    """
    doc_id, case = _find_case_doc(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    if case.get("osticket_ticket_id"):
        system = case.get("ticket_system") or "osticket"
        if not case.get("ticket_system"):
            _update_case(case_id, "ctx._source.ticket_system = params.s", {"s": system})
        return {"ok": True, "ticket_id": case["osticket_ticket_id"],
                "already": True, "system": system}

    ticket_id, error, system = None, None, "osticket"
    try:
        from osticket_bridge import export_single
        ticket_id, error = export_single(case_id)
    except Exception as exc:
        error = f"osTicket bridge unavailable: {exc}"

    if ticket_id is None:
        # Human still needs a record. Local ticket, labelled as local.
        system = "lynx-local"
        try:
            seq = es.count(index="lynx-tickets")["count"] + 1
        except Exception:
            seq = 1
        ticket_id = f"L-{seq:04d}"
        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        try:
            es.index(index="lynx-tickets", document={
                "ticket_id": ticket_id,
                "case_id": case_id,
                "title": f"Lynx case {case_id}",
                "severity": case.get("highest_severity"),
                "created_at": now,
                "created_by": "analyst",
                "system": system,
                "reason": error,
            }, refresh=True)
        except Exception as exc:
            return {"ok": False, "error": f"cannot create ticket record: {exc}"}

    updated = _update_case(doc_id or case_id, (
        "ctx._source.osticket_ticket_id = params.ticket; "
        "ctx._source.ticket_system = params.system; "
        "ctx._source.ticket_opened_at = params.now"), {
        "ticket": str(ticket_id), "system": system,
        "now": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")})
    if not updated:
        return {"ok": False, "error": "ticket created but not saved on the case"}

    _log_action(case_id, "TICKET_OPENED", note=f"{system} ticket {ticket_id}")
    return {"ok": True, "ticket_id": ticket_id, "system": system,
            "local": system == "lynx-local", "note": error}


@app.get("/api/tickets")
async def list_tickets(limit: int = 50):
    """Ticket records created from the console (local fallback or osTicket ids)."""
    try:
        resp = es.search(index="lynx-tickets", body={
            "size": limit, "sort": [{"created_at": {"order": "desc"}}]})
        return {"ok": True, "tickets": [h["_source"] for h in resp["hits"]["hits"]]}
    except Exception:
        return {"ok": True, "tickets": []}



# ---------------------------------------------------------------------------
# NOC/SOC operator features: procedures per alert, ticket classification,
# availability monitoring and shift handover. All human-triggered.
# ---------------------------------------------------------------------------
def _playbook_file(book):
    if book["id"] == "00":
        return os.path.join(OPERATIONS_DIR, book["file"])
    return os.path.join(PLAYBOOK_DIR, book["file"])


def _playbook_markdown(book):
    try:
        with open(_playbook_file(book), encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        return f"Cannot read playbook {book['file']}: {exc}"


@app.get("/api/playbooks")
async def list_playbooks():
    """The written procedures an operator can open from a case."""
    out = []
    for book in PLAYBOOKS.values():
        out.append({"id": book["id"], "title": book["title"],
                    "available": os.path.exists(_playbook_file(book))})
    out.sort(key=lambda b: b["id"])
    return {"ok": True, "playbooks": out}


@app.get("/api/playbooks/{book_id}")
async def get_playbook(book_id: str):
    if not re.fullmatch(r"[0-9]{2}", book_id or "") or book_id not in PLAYBOOKS:
        raise HTTPException(status_code=404, detail=f"Unknown playbook {book_id}")
    book = PLAYBOOKS[book_id]
    return {"ok": True, "id": book["id"], "title": book["title"],
            "markdown": _playbook_markdown(book)}


@app.get("/api/cases/{case_id}/playbook")
async def get_case_playbook(case_id: str):
    """Resolve the procedure for a case from its first behaviour profile."""
    profile, description = None, ""
    try:
        resp = es.search(index="lynx-behaviors", body={
            "size": 1, "query": {"term": {"case_id.keyword": case_id}},
            "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["profile", "description"]})
        hits = resp["hits"]["hits"]
        if hits:
            profile = hits[0]["_source"].get("profile")
            description = hits[0]["_source"].get("description") or ""
    except Exception:
        pass
    book = playbook_for(profile, description)
    return {"ok": True, "id": book["id"], "title": book["title"],
            "profile": profile, "markdown": _playbook_markdown(book)}


@app.post("/api/cases/{case_id}/classify")
async def classify_case(case_id: str, payload: dict):
    """Ticket classification: category + impact x urgency -> priority.

    The process proposes a priority from severity x asset criticality. The
    analyst either confirms it or sets a different impact/urgency (a change).
    The bridge uses the confirmed priority for the ticket, and the help topic
    that matches it drives the SLA.
    """
    category = (payload.get("category") or "").upper()
    impact = (payload.get("impact") or "").upper()
    urgency = (payload.get("urgency") or "").upper()
    actor = (payload.get("actor") or "analyst").strip()
    reason = (payload.get("reason") or "").strip()
    ok, problems = validate_classification(category, impact, urgency)
    if not ok:
        return {"ok": False, "error": "incomplete classification", "problems": problems}
    priority = compute_priority(impact, urgency)
    case = _find_case(case_id) or {}
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    proposed = proposed_priority(case, ASSETS)
    decision = "CONFIRMED" if proposed.get("priority") == priority["priority"] else "CHANGED"
    if decision == "CHANGED" and len(reason) < 5:
        return {"ok": False, "error": "priority changed from "
                f"{proposed.get('priority')} to {priority['priority']}; write a reason (5+ characters)",
                "priority_proposed": proposed, "priority": priority}
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    updated = _update_case(case_id, (
        "ctx._source.ticket_category = params.category; "
        "ctx._source.impact = params.impact; "
        "ctx._source.urgency = params.urgency; "
        "ctx._source.priority = params.priority; "
        "ctx._source.priority_target_minutes = params.target; "
        "ctx._source.priority_proposed = params.proposed; "
        "ctx._source.priority_decision = params.decision; "
        "ctx._source.priority_reason = params.reason; "
        "ctx._source.priority_confirmed_by = params.actor; "
        "ctx._source.priority_confirmed_at = params.now"), {
        "category": category, "impact": impact, "urgency": urgency,
        "priority": priority["priority"], "target": priority["response_target_minutes"],
        "proposed": proposed.get("priority"), "decision": decision,
        "reason": reason or None, "actor": actor, "now": now})
    if not updated:
        return {"ok": False, "error": "classification not saved"}
    _log_action(case_id, "NOTE", actor=actor, note=(
        f"priority {priority['priority']} {decision.lower()} "
        f"(proposed {proposed.get('priority')}; impact {impact}, urgency {urgency}"
        + (f"; reason: {reason}" if reason else "") + ")"))
    return {"ok": True, "case_id": case_id, "priority_decision": decision,
            "priority_proposed": proposed, "priority_reason": reason or None,
            "classification": {"category": category, "impact": impact, "urgency": urgency},
            "priority": priority}


@app.get("/api/noc/status")
async def noc_status():
    """Latest availability checks per host (NOC half of the operator role)."""
    try:
        resp = es.search(index="lynx-noc", body={
            "size": 500, "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": ["@timestamp", "host", "criticality", "check", "ok", "latency_ms"]})
        hits = [h["_source"] for h in resp["hits"]["hits"]]
    except Exception as exc:
        return {"ok": True, "hosts": [], "checked_at": None,
                "note": f"no NOC data yet ({type(exc).__name__})"}
    if not hits:
        return {"ok": True, "hosts": [], "checked_at": None,
                "note": "no checks recorded yet: run the checks button"}
    latest = {}
    for row in hits:  # newest first
        latest.setdefault((row.get("host"), row.get("check")), row)
    rows = list(latest.values())
    from availability_probe import summarise
    return {"ok": True, "hosts": summarise(rows),
            "checked_at": rows[0].get("@timestamp") if rows else None,
            "checks": len(rows), "note": None}


@app.post("/api/noc/check")
async def noc_check():
    """Run the availability checks now (human-triggered, like a NOC shift check)."""
    from availability_probe import run_probe, specs_from_assets, summarise, write_to_es
    specs = specs_from_assets(ASSETS)
    rows = run_probe(specs)
    written, write_error = None, None
    try:
        written = write_to_es(rows)
    except Exception as exc:
        write_error = str(exc)
    return {"ok": True, "hosts": summarise(rows), "checks": len(rows),
            "written": written, "write_error": write_error}


def _cases_for_shift(size=300):
    resp = es.search(index="lynx-cases", body={
        "size": size,
        "_source": ["case_id", "status", "assignee", "risk_score", "grouped_by",
                    "created_at", "priority", "priority_score", "ticket_category"]})
    return [case_context(h["_source"], ASSETS) for h in resp["hits"]["hits"]]



# ---------------------------------------------------------------------------
# GET /api/cases/{case_id}/diagnostics
# Tells the console which data sources exist for this case, so an empty tab is
# explained instead of looking broken. Replay cases never had raw telemetry.
# ---------------------------------------------------------------------------
RAW_TREE_INDEXES = ("logs-winlog.winlog-default", "logs-windows.*",
                    "logs-endpoint.events.process-*", "lynx-raw-evidence",
                    "logs-june10-sysmon-replay")
NDR_INDEXES = ("filebeat-*", "logs-endpoint.events.network-*")


def _index_counts(indexes, host=None, start=None, end=None):
    """Return (available, doc_count, error) for a set of telemetry indices.

    available = the indices could be queried (even if empty). Missing indices in
    the list are ignored so one absent index does not hide the evidence index.
    """
    pattern = ",".join(indexes)
    query = {"match_all": {}}
    if host or (start and end):
        must, flt = [], []
        if host:
            must.append({"term": {"host.name": host}})
        if start and end:
            flt.append({"range": {"@timestamp": {"gte": start, "lte": end}}})
        query = {"bool": {"must": must or [{"match_all": {}}], "filter": flt}}
    try:
        resp = es.count(index=pattern, query=query,
                        ignore_unavailable=True, allow_no_indices=True)
        return True, resp.get("count", 0), None
    except Exception as exc:
        return False, 0, str(exc)[:160]


def _case_host(case_id, case):
    """Host used by the tabs: the behaviour host wins over the case summary field.

    June replay cases say grouped_by.shared_host = 'win-soc-lab' while their
    behaviours and raw documents say 'WIN-SOC-01'. Mixing the two made every
    raw-telemetry count zero.
    """
    try:
        resp = es.search(index="lynx-behaviors", body={
            "size": 1, "query": {"term": {"case_id.keyword": case_id}},
            "sort": [{"timestamp": {"order": "asc"}}], "_source": ["host"]})
        hits = resp["hits"]["hits"]
        if hits:
            host = hits[0]["_source"].get("host")
            if host:
                return host
    except Exception:
        pass
    grouped = case.get("grouped_by") or {}
    return grouped.get("shared_host") or case.get("host")


@app.get("/api/cases/{case_id}/diagnostics")
async def case_diagnostics(case_id: str):
    """Per-case data availability: behaviours, raw telemetry, NDR."""
    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")

    host = _case_host(case_id, case)
    behaviours, first_ts, last_ts = 0, None, None
    try:
        resp = es.search(index="lynx-behaviors", body={
            "size": 0,
            "query": {"term": {"case_id.keyword": case_id}},
            "aggs": {"min_ts": {"min": {"field": "timestamp"}},
                     "max_ts": {"max": {"field": "timestamp"}}},
        })
        total = resp["hits"]["total"]
        behaviours = total.get("value", 0) if isinstance(total, dict) else int(total)
        agg = resp.get("aggregations") or {}
        first_ts = ((agg.get("min_ts") or {}).get("value_as_string"))
        last_ts = ((agg.get("max_ts") or {}).get("value_as_string"))
    except Exception:
        pass

    start = end = None
    if first_ts and last_ts:
        try:
            start = (datetime.fromisoformat(first_ts.replace("Z", "+00:00"))
                     - timedelta(minutes=15)).isoformat()
            end = (datetime.fromisoformat(last_ts.replace("Z", "+00:00"))
                   + timedelta(minutes=15)).isoformat()
        except Exception:
            start = end = None

    if behaviours > 0:
        raw_available, raw_docs, raw_error = _index_counts(RAW_TREE_INDEXES, host, start, end)
        # NDR records carry src_ip/dest_ip, not host.name: window-only count.
        ndr_available, ndr_docs, ndr_error = _index_counts(NDR_INDEXES, None, start, end)
    else:
        # No behaviours = no time window to measure; do not report unrelated docs.
        raw_available, raw_docs, raw_error = True, 0, None
        ndr_available, ndr_docs, ndr_error = True, 0, None

    origin = case.get("data_origin")
    if not origin:
        if str(case.get("created_at", "")).startswith("2026-06"):
            origin = "replay"
        elif raw_docs > 0 or ndr_docs > 0:
            origin = "live"
        else:
            origin = "unknown"

    notes = []
    if behaviours == 0:
        notes.append("no behaviour records for this case: timeline and detection logic stay empty")
    if not raw_available:
        notes.append("raw telemetry absent: process tree and raw events cannot render")
    elif raw_docs == 0:
        notes.append("raw telemetry index exists but has no events for this host/window")
    if not ndr_available or ndr_docs == 0:
        notes.append("no NDR events for this window: cross-layer shows no network corroboration")
    if origin == "replay":
        notes.append("replay case: decisions and reports are real, raw events were never archived")

    return {"ok": True, "case_id": case_id, "data_origin": origin,
            "host": host,
            "behaviours": {"count": behaviours, "first_ts": first_ts, "last_ts": last_ts},
            "raw_telemetry": {"available": raw_available, "docs": raw_docs, "error": raw_error},
            "network": {"available": ndr_available, "docs": ndr_docs, "error": ndr_error},
            "notes": notes}



@app.get("/api/cases/{case_id}/raw_events")
async def case_raw_events(case_id: str, limit: int = 100):
    """Raw telemetry documents for a case: archived evidence, or live indices."""
    case = _find_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found")
    host = _case_host(case_id, case)

    first_ts = last_ts = None
    try:
        resp = es.search(index="lynx-behaviors", body={
            "size": 0, "query": {"term": {"case_id.keyword": case_id}},
            "aggs": {"min_ts": {"min": {"field": "timestamp"}},
                     "max_ts": {"max": {"field": "timestamp"}}}})
        agg = resp.get("aggregations") or {}
        first_ts = (agg.get("min_ts") or {}).get("value_as_string")
        last_ts = (agg.get("max_ts") or {}).get("value_as_string")
    except Exception:
        pass

    start = end = None
    if first_ts and last_ts:
        start = (datetime.fromisoformat(first_ts.replace("Z", "+00:00"))
                 - timedelta(minutes=15)).isoformat()
        end = (datetime.fromisoformat(last_ts.replace("Z", "+00:00"))
               + timedelta(minutes=15)).isoformat()

    if not (host and start and end):
        return {"ok": True, "events": [], "count": 0,
                "window": {"start": start, "end": end},
                "note": "no behaviour records: nothing to anchor a raw-event window"}

    try:
        resp = es.search(
            index=",".join(RAW_TREE_INDEXES),
            ignore_unavailable=True, allow_no_indices=True,
            body={"size": min(limit, 500),
                  "query": {"bool": {"must": [{"term": {"host.name": host}}],
                                     "filter": [{"range": {"@timestamp": {"gte": start, "lte": end}}}]}},
                  "sort": [{"@timestamp": {"order": "asc"}}],
                  "_source": ["@timestamp", "event.code", "event.dataset",
                              "process.name", "process.executable", "process.command_line",
                              "process.pid", "process.parent.pid", "process.parent.executable",
                              "winlog.event_id", "winlog.event_data.Image",
                              "winlog.event_data.CommandLine", "winlog.event_data.ParentImage",
                              "winlog.event_data.ProcessId", "winlog.event_data.ParentProcessId",
                              "winlog.event_data.TargetObject", "winlog.event_data.TargetFilename",
                              "data_origin", "synthetic", "_evidence_file"]})
    except Exception as exc:
        return {"ok": True, "events": [], "count": 0, "error": str(exc)[:160],
                "window": {"start": start, "end": end}}

    events = []
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        ed = ((src.get("winlog") or {}).get("event_data") or {})
        proc = src.get("process") or {}
        parent = proc.get("parent") or {}
        events.append({
            "id": hit["_id"],
            "timestamp": src.get("@timestamp"),
            "event_code": str((src.get("event") or {}).get("code")
                              or (src.get("winlog") or {}).get("event_id") or ""),
            "image": ed.get("Image") or proc.get("executable") or "",
            "command_line": ed.get("CommandLine") or proc.get("command_line") or "",
            "parent_image": ed.get("ParentImage") or parent.get("executable") or "",
            "pid": ed.get("ProcessId") or proc.get("pid"),
            "ppid": ed.get("ParentProcessId") or parent.get("pid"),
            "target": ed.get("TargetObject") or ed.get("TargetFilename") or "",
            "evidence_file": src.get("_evidence_file"),
            "synthetic_pid": bool((src.get("synthetic") or {}).get("pid")),
            "data_origin": src.get("data_origin"),
        })
    return {"ok": True, "events": events, "count": len(events),
            "window": {"start": start, "end": end},
            "note": None if events else "no raw documents for this host and window"}

@app.get("/api/shift")
async def get_shift(segment: str = ""):
    """Current shift preview: open cases, snapshot, and the last handover."""
    try:
        cases = _cases_for_shift()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    segment = segment if segment in SHIFT_SEGMENTS else current_shift_segment()
    draft = build_handover(segment, "analyst", "", cases)
    last = None
    try:
        resp = es.search(index="lynx-shifts", body={
            "size": 1, "sort": [{"saved_at": {"order": "desc"}}]})
        hits = resp["hits"]["hits"]
        if hits:
            last = hits[0]["_source"]
    except Exception:
        pass
    return {"ok": True, "segment": segment, "shift_id": draft["shift_id"],
            "segments": list(SHIFT_SEGMENTS), "snapshot": draft["snapshot"],
            "last_handover": last}


@app.post("/api/shift/handover")
async def save_handover(payload: dict):
    """Save the end-of-shift handover note. Human action, written record."""
    analyst = (payload.get("analyst") or "analyst").strip()
    note = (payload.get("note") or "").strip()
    segment = payload.get("segment") or ""
    segment = segment if segment in SHIFT_SEGMENTS else current_shift_segment()
    if len(note) < 10:
        return {"ok": False, "error": "handover note must be at least 10 characters"}
    try:
        doc = build_handover(segment, analyst, note, _cases_for_shift())
        es.index(index="lynx-shifts", document=doc, refresh=True)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "handover": doc}


@app.get("/api/shift/handovers")
async def list_handovers(limit: int = 10):
    try:
        resp = es.search(index="lynx-shifts", body={
            "size": limit, "sort": [{"saved_at": {"order": "desc"}}]})
        return {"ok": True, "handovers": [h["_source"] for h in resp["hits"]["hits"]]}
    except Exception:
        return {"ok": True, "handovers": []}

# ---------------------------------------------------------------------------
# GET /api/hunt/templates
# Screen 4 — returns template catalogue (metadata only, no execution)
# ---------------------------------------------------------------------------
@app.get("/api/hunt/templates")
async def get_hunt_templates():
    """All hunt template metadata. Used by Screen 4 sidebar to populate template list."""
    from hunt_templates import list_templates
    return {"ok": True, "templates": list_templates()}


# ---------------------------------------------------------------------------
# POST /api/hunt
# Screen 4 — execute a hunt template with analyst-supplied params
# Body: { "template_id": "HT-01", "params": { "host": "...", "hours": 24 } }
# ---------------------------------------------------------------------------
@app.post("/api/hunt")
async def run_hunt(payload: dict):
    """
    Execute a hunt template against raw Sysmon telemetry.

    Returns columns + rows for the results table, plus the rendered ES|QL
    query string so the analyst can see exactly what ran.
    """
    from hunt_templates import run_hunt as _run_hunt

    template_id = payload.get("template_id")
    params      = payload.get("params", {})

    if not template_id:
        return {"ok": False, "error": "Missing template_id"}

    result = _run_hunt(template_id, **params)

    if not isinstance(result, dict) or "ok" not in result:
        return {"ok": False, "error": "Invalid engine response"}

    return result


# ---------------------------------------------------------------------------
# POST /api/hunt/raw_esql
# Screen 4 internal — executes a raw ES|QL query string directly.
# Used by Create Behavior flow to fetch real event context for a hunt row.
# ---------------------------------------------------------------------------
@app.post("/api/hunt/raw_esql")
async def hunt_raw_esql(payload: dict):
    """Execute a raw ES|QL query. Used internally by Create Behavior to fetch real event context."""
    query = payload.get("query", "").strip()
    if not query:
        return {"ok": False, "error": "Missing query"}
    try:
        resp    = es.esql.query(body={"query": query})
        columns = resp.get("columns", [])
        rows    = resp.get("values",  [])
        return {"ok": True, "columns": columns, "rows": rows, "total": len(rows)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---------------------------------------------------------------------------
# POST /api/hunt/create_behavior
# Screen 4 — create a behavior document from a hunt result row (4.11)
# ---------------------------------------------------------------------------
@app.post("/api/hunt/create_behavior")
async def hunt_create_behavior(payload: dict):
    """
    Create a behavior from a hunt result row.
    Fields: description, tactic, severity, host, hunt_template, hunt_context, status
    """
    try:
        required = ["description", "tactic", "severity"]
        for f in required:
            if not payload.get(f):
                return {"ok": False, "error": f"Missing required field: {f}"}

        import hashlib, time
        raw_id      = hashlib.md5(
            f"{payload.get('description')}{payload.get('host','')}{time.time()}".encode()
        ).hexdigest()[:8].upper()
        behavior_id = f"BEH-{raw_id}"

        doc = {
            "behavior_id":   behavior_id,
            "description":   payload.get("description"),
            "tactic":        payload.get("tactic"),
            "severity":      payload.get("severity"),
            "host":          payload.get("host"),
            "status":        payload.get("status", "NEW"),
            "source":        "HUNT",
            "hunt_template": payload.get("hunt_template"),
            "hunt_context":  payload.get("hunt_context"),
            "timestamp":     datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "fire_reasons":  [f"Hunt result from {payload.get('hunt_template', 'unknown')}"],
        }

        resp = es.index(index="lynx-behaviors", document=doc)
        if resp.get("result") not in ("created", "updated"):
            return {"ok": False, "error": f"Unexpected ES result: {resp.get('result')}"}

        return {"ok": True, "behavior_id": behavior_id}

    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---------------------------------------------------------------------------
# POST /api/brief
# Investigation screen — generate LLM AI briefing for a behavior.
# Advisory only. The LLM never scores, labels, or classifies.
# Caches result in lynx-briefings index so repeat loads are instant.
# ---------------------------------------------------------------------------
@app.post("/api/brief")
async def generate_brief(payload: dict):
    """
    Generate an AI briefing for a behavior using a local LLM (Ollama)."""
    import httpx, json as _json

    behavior_id = payload.get("behavior_id")
    if not behavior_id:
        return {"ok": False, "error": "Missing behavior_id"}

    # Fetch behavior doc from ES
    try:
        resp = es.search(
            index="lynx-behaviors",
            body={
                "size": 1,
                "query": {"term": {"behavior_id.keyword": behavior_id}}
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            return {"ok": False, "error": f"Behavior {behavior_id} not found"}
        b = hits[0]["_source"]
    except Exception as e:
        return {"ok": False, "error": f"ES fetch failed: {str(e)}"}

    # Build prompt — deterministic engine fields only, no scoring
    prompt = f"""You are an analyst assistant inside a SOC investigation console called Lynx.
A detection engine has flagged a suspicious behavior. Explain it clearly to a SOC analyst.

Behavior details:
- Description: {b.get('description', 'unknown')}
- Process: {b.get('image', 'unknown')}
- Command line: {b.get('command_line', 'none')}
- Tactic: {b.get('tactic', 'unknown')}
- MITRE technique: {b.get('mitre_technique', 'unknown')}
- Severity: {b.get('severity', 'unknown')}
- Host: {b.get('host', 'unknown')}
- Timestamp: {b.get('timestamp', 'unknown')}
- Fire reasons: {', '.join(b.get('fire_reasons', []))}

Respond in exactly this JSON format with no extra text, no markdown, no backticks:
{{
  "summary": "2-3 sentence plain English explanation of what happened and why it is suspicious",
  "next_steps": [
    "First concrete investigative action the analyst should take",
    "Second concrete investigative action",
    "Third concrete investigative action"
  ],
  "escalate": true
}}

escalate should be true if severity is HIGH or CRITICAL, false otherwise."""

    # Call local Ollama — free, offline, no cloud API key
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(
                "http://localhost:11434/api/chat",
                json={
                    "model":    "qwen2.5:7b",
                    "stream":   False,
                    "messages": [{"role": "user", "content": prompt}]
                }
            )
            r.raise_for_status()
            raw = r.json()["message"]["content"].strip()
    except Exception:
        briefing = None
    else:
        try:
            briefing = _json.loads(raw)
        except Exception:
            clean = raw.replace("```json", "").replace("```", "").strip()
            briefing = _json.loads(clean)
    if not briefing:
        # Offline fallback: deterministic briefing from the behavior doc
        briefing = {
            "summary": (f"{b.get('description', 'Suspicious behavior')} on {b.get('host', 'unknown host')} "
                        f"via {b.get('image', 'unknown process')}. Tactic: {b.get('tactic', 'unknown')}, "
                        f"MITRE {b.get('mitre_technique', 'n/a')}."),
            "next_steps": [
                "Open the process tree and check parent-child relationships",
                "Review sibling behaviors in the same case window",
                "Correlate with network telemetry for the same timestamp",
            ],
            "escalate": b.get("severity") in ("HIGH", "CRITICAL"),
        }

    # Cache in lynx-briefings — failure is non-fatal, still return briefing
    try:
        doc = {
            "behavior_id":  behavior_id,
            "summary":      briefing.get("summary"),
            "next_steps":   briefing.get("next_steps", []),
            "escalate":     briefing.get("escalate", False),
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "model":        "local-ollama/qwen2.5:7b"
        }
        es.index(index="lynx-briefings", document=doc)
    except Exception:
        pass

    return {"ok": True, "briefing": briefing}


# ---------------------------------------------------------------------------
# GET /api/brief/{behavior_id}
# Fetch cached briefing — avoids re-calling LLM on page reload
# ---------------------------------------------------------------------------
@app.get("/api/brief/{behavior_id}")
async def get_brief(behavior_id: str):
    """Fetch the most recent cached LLM briefing from lynx-briefings.

    Resolve by document id first (the frontend sends the _id), then by the
    behavior_id field — archived imports carry garbled field values.
    """
    try:
        resp = es.search(
            index="lynx-briefings",
            body={
                "size": 1,
                "query": {"ids": {"values": [behavior_id]}},
                "sort": [{"generated_at": {"order": "desc"}}]
            }
        )
        hits = resp["hits"]["hits"]
        if not hits:
            resp = es.search(
                index="lynx-briefings",
                body={
                    "size": 1,
                    "query": {"term": {"behavior_id.keyword": behavior_id}},
                    "sort": [{"generated_at": {"order": "desc"}}]
                }
            )
            hits = resp["hits"]["hits"]
        if not hits:
            # No cached briefing: build the deterministic one from the behavior doc.
            bresp = es.search(
                index="lynx-behaviors",
                body={
                    "size": 1,
                    "query": {"ids": {"values": [behavior_id]}},
                }
            )
            bhits = bresp["hits"]["hits"]
            if not bhits:
                bresp = es.search(
                    index="lynx-behaviors",
                    body={
                        "size": 1,
                        "query": {"term": {"behavior_id.keyword": behavior_id}},
                    }
                )
                bhits = bresp["hits"]["hits"]
            if not bhits:
                return {"ok": False, "error": "No briefing cached"}
            b = bhits[0]["_source"]
            cmd = (b.get("command_line") or "").strip()
            cmd_line = f" Observed command line: {cmd}." if cmd else ""
            sev = b.get("severity", "unknown").upper()
            reasons = b.get("fire_reasons") or []
            why = f" Detection reasons: {'; '.join(reasons)}." if reasons else ""
            return {"ok": True, "briefing": {
                "summary": (f"{b.get('description', 'Suspicious behavior')} on {b.get('host', 'unknown host')} — "
                            f"tactic {b.get('tactic', 'unknown')}, MITRE {b.get('mitre_technique', 'n/a')}, "
                            f"severity {sev}.{why}{cmd_line}"),
                "next_steps": [
                    "Validate: is this process legitimate or the attack pattern?",
                    "Scope: check the process tree for the parent-child chain",
                    "Context: read the MITRE technique and the similar past cases",
                    "Correlate: pull the network telemetry for the same window",
                    "Act: escalate, contain, or document and close",
                ],
                "escalate": sev in ("HIGH", "CRITICAL"),
            }}
        return {"ok": True, "briefing": hits[0]["_source"]}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ---------------------------------------------------------------------------
# POST /api/hunt/copilot
# Screen 4 — LLM co-pilot interpretation of hunt results (4.10)
# Ephemeral: no ES persistence. Cached client-side in LAST_RESULT.copilot.
# ---------------------------------------------------------------------------

COPILOT_PROMPT_SYSTEM = """You are a detection engineer co-pilot embedded in a SOC investigation console.
You receive hunt results from Elasticsearch ES|QL queries and provide concise, accurate analysis.
Respond ONLY with valid JSON matching this exact schema — no preamble, no markdown fences:
{
  "summary": "2-3 sentence interpretation of what the results show",
  "findings": ["finding 1", "finding 2"],
  "mitre_tags": ["T1059.001"],
  "recommended_actions": ["action 1", "action 2"],
  "limitations": ["Interpretation based only on returned rows, not full telemetry corpus"]
}
Rules:
- summary must state what the hunt found, not what the hunt template does
- findings must reference specific values from the rows where possible
- mitre_tags: only include if genuinely supported by the data; empty array is fine
- recommended_actions: concrete analyst next steps, not generic advice
- limitations: always include the scope limitation sentence verbatim as shown above
- Never claim certainty about attacker intent from rows alone"""


@app.post("/api/hunt/copilot")
async def hunt_copilot(payload: dict):
    """
    Generate LLM co-pilot interpretation of hunt results.
    Receives compact payload: template metadata + columns + up to 20 preview rows.
    Returns structured JSON: summary, findings, mitre_tags, recommended_actions, limitations.
    No ES write — ephemeral, cached client-side only.
    """
    import httpx, json as _json


    template_id          = payload.get("template_id", "unknown")
    template_name        = payload.get("template_name", template_id)
    template_description = payload.get("template_description", "")
    query                = payload.get("query", "")
    columns              = payload.get("columns", [])
    total_rows           = payload.get("total_rows", 0)
    preview_rows         = payload.get("preview_rows", [])
    suspicious_count     = payload.get("suspicious_row_count", 0)

    # Build compact readable row preview — cap at 20 rows
    # Sanitize newlines before truncation so large command lines don't break prompt structure
    rows_text = ""
    if preview_rows and columns:
        rows_text = " | ".join(str(c) for c in columns) + "\n"
        for row in preview_rows[:20]:
            rows_text += " | ".join(
                str(v).replace("\n", " ").replace("\r", " ")[:120]
                if v is not None else "null"
                for v in row
            ) + "\n"

    user_prompt = f"""Hunt template: {template_name} ({template_id})
Template purpose: {template_description}

ES|QL query executed:
{query}

Results: {total_rows} rows ({suspicious_count} flagged suspicious by client heuristics)
Columns: {', '.join(str(c) for c in columns)}

Row preview (up to 20 rows):
{rows_text if rows_text else '(no rows)'}

Interpret these results for a SOC analyst."""

    try:
        async with httpx.AsyncClient(timeout=25.0) as client:
            resp = await client.post(
                "http://localhost:11434/api/chat",
                json={
                    "model":    "qwen2.5:7b",
                    "stream":   False,
                    "system":   COPILOT_PROMPT_SYSTEM,
                    "messages": [{"role": "user", "content": user_prompt}],
                },
            )
        resp.raise_for_status()
        raw = resp.json()["message"]["content"].strip()

        # Two-pass JSON parse: the model sometimes wraps the response in backticks.
        try:
            copilot = _json.loads(raw)
        except _json.JSONDecodeError:
            clean   = raw.replace("```json", "").replace("```", "").strip()
            copilot = _json.loads(clean)

        # Enforce limitations field — always present regardless of model output
        if not copilot.get("limitations"):
            copilot["limitations"] = [
                "Interpretation based only on returned rows, not full telemetry corpus"
            ]

        return {"ok": True, "copilot": copilot}

    except httpx.HTTPStatusError as e:
        return {"ok": False, "error": f"LLM API HTTP {e.response.status_code}"}
    except _json.JSONDecodeError:
        return {"ok": False, "error": "LLM returned non-JSON"}
    except Exception:
        # Offline fallback: honest placeholder interpretation
        return {"ok": True, "copilot": {
            "summary": "No local model running, so no auto-interpretation here. The rows are what we have, and they are enough to start.",
            "findings": [],
            "mitre_tags": [],
            "recommended_actions": ["Review the returned rows", "Pivot on any unexplained processes"],
            "limitations": ["Deterministic offline fallback"]}}


# ---------------------------------------------------------------------------
# POST /api/phishing/analyze
# ---------------------------------------------------------------------------
from phishing_analyzer import analyze_email  # noqa: E402


@app.post("/api/phishing/analyze")
async def phishing_analyze(payload: dict):
    """Deterministic phishing triage on a raw email (headers + body).

    Offline analysis: indicators, L1 phishing signals, 0-100 score and
    MITRE ATT&CK mapping. No AI service involved.
    """
    raw = (payload or {}).get("raw", "")
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(status_code=400, detail="raw email text is required")
    return analyze_email(raw)


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
