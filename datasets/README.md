# Replayable Datasets

Sanitized JSON exports of live Elasticsearch telemetry from the lab stress
test on 10/06/2026. The purpose is simple: the console can be rehydrated on
a fresh machine without the original lab hardware.

## Source

| Property | Value |
|---|---|
| Host | WIN-SOC-01 (Windows 10, 10.77.20.10) |
| Attack framework | Atomic Red Team (330 atomics installed) |
| Execution window | 16:45-17:16 UTC, 10/06/2026 |
| Cases formed | 6 (CASE-001 through CASE-006) |
| Total behaviors | 708 across all cases |
| EDR pipeline | Sysmon EID 1/10/11/13 via Elastic Agent into Elasticsearch |
| NDR pipeline | Suricata EVE via Filebeat 7.14.0 into Elasticsearch |

## Techniques executed

| Technique | ID | Tactic |
|---|---|---|
| Process Discovery | T1057 | Discovery |
| System Information Discovery | T1082 | Discovery |
| Network Configuration Discovery | T1016 | Discovery |
| Network Connections Discovery | T1049 | Discovery |
| System Owner/User Discovery | T1033 | Discovery |
| PowerShell Execution | T1059.001 | Execution |
| Windows Command Shell | T1059.003 | Execution |
| Registry Run Key Persistence | T1547.001 | Persistence |
| Scheduled Task Creation | T1053.005 | Persistence |
| Local Account Creation | T1136.001 | Persistence |
| OS Credential Dumping (LSASS) | T1003.001 | Credential Access |
| Modify Registry | T1112 | Defense Evasion |

## Files

| File | Description | Behaviors | Size |
|---|---|---|---|
| lynx-cases-2026-06-10.json | All 6 cases from case_grouper.py | 6 cases | 4.4KB |
| behaviors-CASE-004-2026-06-10.json | Primary demo case. 251 behaviors, full kill chain, cross-layer corroborated | 251 | 155KB |
| behaviors-CASE-005-2026-06-10.json | 53 behaviors. EXECUTION + DEFENSE_EVASION + DISCOVERY | 53 | 33KB |
| behaviors-CASE-006-2026-06-10.json | 52 behaviors. EXECUTION + PERSISTENCE + DISCOVERY | 52 | 32KB |
| lynx-actions-2026-06-10.json | Analyst actions audit trail from the investigation session | - | 1.4KB |

## Notes on missing data

CASE-001, CASE-002, and CASE-003 behavior exports are empty or near-empty
because of an Elasticsearch index mapping problem. Those cases were written
to an older index shard where the `case_id.keyword` mapping was not applied
yet. The behaviors exist in Elasticsearch but cannot be pulled with the
normal API query pattern.

CASE-004, CASE-005, and CASE-006 were written after the mapping fix and
export cleanly.

One consequence to be aware of when reading the exports side by side:
`lynx-cases-2026-06-10.json` keeps the **original** behavior counts written
by the grouper at case-creation time (CASE-001 = 247, CASE-002 = 51,
CASE-003 = 54), while the corresponding behavior exports hold 2, 0 and 0
documents. The counts are historical facts about the live cluster, not a
statement about what is in these files; the console flags those cases as
PARTIAL ARCHIVE instead of pretending the behaviors exist.

Suricata EVE (NDR) data is not included. The cross-layer corroboration for
CASE-004 (12 Suricata network events independently confirming PowerShell
HTTP activity) needs the live pfSense Filebeat pipeline to replay
meaningfully. It cannot be represented as a static JSON export.

## Replaying the dataset

Load the data into a fresh Elasticsearch with the import script:

```bash
# 1. Import cases, behaviors, and actions
ES_PASS='<elastic password>' python3 lynx/capture_telemetry_recorder/import_datasets.py

# 2. Re-form case relationships
ES_PASS='<elastic password>' python3 lynx/group_case_grouper/case_grouper.py

# 3. Open the console
# http://localhost:5173
```

The exported JSON files are in the console's API response format, not the
Elasticsearch bulk format. The import script does the transformation. The
cases and behaviors are self-contained; the original Sysmon pipeline does
not need to be active.

## Related artifacts

| Artifact | Location |
|---|---|
| IR-006 investigation report | `investigation-reports/IR-006/` |
| Sigma detection rules | `sigma-rules/` |
| Lynx behavior profiles | `lynx/detect_signal_detector/signal_detector.py` |
| Attack scenario script | `lynx/IR-001-Scenario.ps1` (not included in this repository) |

---

## Portable lab bundle (the permanent fix)

The 6-case JSON export above carries **cases and behaviours only**. The console
tabs that show the Process tree, Raw events and Cross-layer read **raw
telemetry** (Sysmon/Elastic Defend process events and Suricata records), which
was never exported. That is why those tabs were always empty on a fresh clone.

`datasets/bundle/` fixes that: a gzipped export of the whole lab.

| Content | Files | Docs |
|---|---|---|
| Cases | `cases.json.gz` | 14 |
| Behaviours (deduplicated by behaviour_id) | `behaviors/CASE-XXX.json.gz` | 5,027 |
| Analyst actions | `actions.json.gz` | 72 |
| Raw process events (tree source) | `raw/CASE-XXX.json.gz` | 18,704 |
| NDR records (cross-layer source) | `ndr/CASE-XXX.json.gz` | 6,045 |

### Fresh cluster

    docker compose -f docker/elastic/docker-compose.yml up -d elasticsearch
    python3 lynx/capture_telemetry_recorder/import_lab_bundle.py
    bash lynx/start_lynx.sh

`import_lab_bundle.py` writes:
- `lynx-cases`, `lynx-behaviors`, `lynx-actions` (create-only, safe to re-run)
- `lynx-raw-evidence` (raw process events with tree-builder mappings)
- `filebeat-lynx-archive` (NDR records with `text + keyword` fields, so the
  `src_ip.keyword` / `event_type.keyword` queries work)

### Refresh the bundle after new runs

    ES_PASS='<password>' python3 lynx/capture_telemetry_recorder/export_lab_bundle.py

Caps and limits: 3,000 raw documents and 3,000 NDR records per case window
(Elasticsearch rejects from+size > 10,000), deduplicated across cases. The tree
rebuilds from the documents in the window, so very busy cases may show a
partial tree. Export the bundle before ever running `docker volume prune`:
the Elasticsearch volume is the only copy of the original raw telemetry.

### Why the tabs were empty - the three backend causes

1. **No raw data in the repo.** The tree queries `logs-winlog.winlog-default`,
   `logs-windows.*`, `logs-endpoint.events.process-*` and the archive index. On
   a fresh clone none of those exist, so every query returned nothing.
2. **Different hosts in different documents.** The case summary said
   `grouped_by.shared_host = win-soc-lab` while the behaviours and raw documents
   said `WIN-SOC-01`. The tree used one, the raw-events tab the other.
3. **Schema mismatch between data sources.** Windows Elastic Defend events carry
   `event.action` but no `event.code` (the tree filters on `event.code: "1"`);
   Linux needs `event.action: "exec"`; NDR is queried as `event_type.keyword` and
   `src_ip.keyword`, which need those subfields in the mapping.

All three are now handled: host resolution reads the behaviours first, the
bundle export normalizes the event fields, and the import creates explicit
mappings the backend queries expect.
