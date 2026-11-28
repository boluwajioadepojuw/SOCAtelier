# SOCAtelier

[![CI](https://github.com/boluwajioadepojuw/SOCAtelier/actions/workflows/ci.yml/badge.svg)](https://github.com/boluwajioadepojuw/SOCAtelier/actions/workflows/ci.yml)

A home SOC lab I built to practice the L1 loop end to end: take logs in,
find the bad stuff, work the case, write it up. Everything runs on one
machine with Docker; nothing here needs a second PC or a paid license.

## Screenshots

All captured from the live console on 30/09-01/10/2026:

- [Case queue](screenshots/01-Case_Queue.png) - 10 open cases with risk and severity
- [Case selected - process tree](screenshots/02-Case_Selected_Process_Tree.png)
- [Cross-layer corroboration](screenshots/03-Cross_Layer.png) - EDR behavior confirmed by gateway flows
- [Live Linux case](screenshots/04-Live_Linux_Case.png) - real telemetry from this machine
- [Hunt workbench](screenshots/05-Hunt_Workbench.png)
- [Coverage map](screenshots/06-Coverage_Map.png)
- [Action log](screenshots/07-Action_Log.png)

## The L1 loop, as a sequence

```mermaid
sequenceDiagram
    participant R as Raw telemetry
    participant D as Signal detector
    participant G as Case grouper
    participant C as Lynx console
    participant A as Analyst
    participant T as osTicket
    R->>D: events (Sysmon / Elastic Defend / Suricata)
    D->>D: match against 90 behavioral profiles + 10 syslog patterns
    D->>G: behaviors
    G->>C: case (host + 10min window + risk)
    C->>A: queue, process tree, cross-layer context
    A->>A: triage: confirm, scope, decide
    A->>T: escalate (alert-to-ticket bridge)
    A->>C: write the investigation report
```

## What is inside

- Elasticsearch 8.17 + Kibana 8.17 as the SIEM core: 732k ECS log documents,
  29.8k Suricata NDR events, 1,442 prebuilt detection rules (98 enabled),
  2,847 alerts and five imported Kibana dashboards. Full setup and usage:
  [docker/elastic/README.md](docker/elastic/README.md)
- Suricata on the gateway for network detection (lab rule SID 9000077 for
  internal RFC1918 SYN sweeps, which the stock ET ruleset ignores)
- Sysmon (Windows) and Elastic Defend (Linux) endpoint telemetry
- Lynx, my investigation console (FastAPI + React): case queue, process
  trees, cross-layer timeline, hunt templates, analyst action trail, and a
  phishing triage tab (paste headers/body, extract indicators, map to
  MITRE - deterministic, offline)
- osTicket as the alert-to-ticket bridge — the same loop a real SOC L1
  works every day (see IR-007). Real osTicket setup and the API-key repair
  (the 401 that breaks ticketing): [docker/osticket/README.md](docker/osticket/README.md).
  Ticketing and closure are **100% human**:
  no bulk export, no automatic status change; the analyst owns the queue
  (see lynx/WORKFLOW.md)
- How to triage, in simple English: [operations/TRIAGE_METHOD.md](operations/TRIAGE_METHOD.md)
  plus 8 one-page playbooks in [operations/playbooks/](operations/playbooks/)
- The full lab is portable: `datasets/bundle/` (14 cases, 5,027 behaviours,
  18,704 raw process documents, 6,045 NDR records) is imported with
  `python3 lynx/capture_telemetry_recorder/import_lab_bundle.py`, so a fresh
  clone renders the process tree, raw events and cross-layer tabs without the
  original Docker volume
- Data provenance is explicit: every case shows a banner with its origin
  (`live` / `replay`), behaviour count, raw-event docs and NDR docs, so an empty
  tab is explained instead of looking broken. Archived evidence can be loaded
  with `python3 lynx/capture_telemetry_recorder/import_raw_events.py`
- Measured evidence, not claims: [examples/](examples/) holds the
  false-positive baseline (30 benign events, 21 -> 16 hits, 3 -> 0 unwanted),
  a case worked end to end, and a benign case closed with a written reason

## Detection content

- 97 Sysmon detection rules mapped to MITRE ATT&CK
  (detection-rules/lynx-detection-rules.ndjson)
- 29 Sigma rules, portable versions of the same detections (sigma-rules/),
  checked in CI by [SigScope](https://github.com/boluwajioadepojuw/SigScope): ATT&CK coverage gate + backlog artifact
- detections exercised with Atomic Red Team runs
- Splunk detections exercised end to end: datasets/splunk-replay/ replays
  real Mordor Windows captures (plus a labeled 4625 burst) through the
  SplunkHarbor lab; all five SPL detections fire - evidence in
  [datasets/splunk-replay/README.md](datasets/splunk-replay/README.md)

## Benchmark

The Atomic Red Team stress run (10/06/2026, 330 atomics, 708 behaviors) is
measured against the rule set in CI on every push:

- 12 of 12 executed techniques covered by detection rules (100 percent)
- 9 of 12 executed techniques produced live behavior detections (75 percent,
  358 behaviors)
- remaining evidence work: re-run the three techniques that produced no
  behaviors (T1049, T1003.001, T1112) through the live pipeline

Artifacts: [.benchmarks/benchmark-report.md](.benchmarks/benchmark-report.md)
and [.benchmarks/coverage-matrix.csv](.benchmarks/coverage-matrix.csv).
Regenerate with `python3 lynx/benchmark_coverage/benchmark_coverage.py`.

## Incident reports

investigation-reports/ has fourteen write-ups: six Windows cases
(case-IR-001..006), the osTicket workflow (IR-007), and seven Linux runs
(LIR-001..007). Each one follows a single alert from detection to the
full kill chain, correlates EDR and NDR telemetry, and ties every step to
its ATT&CK technique. The report shape is documented in
[TEMPLATE.md](investigation-reports/TEMPLATE.md), including the
deduplication section that maps behaviors back to their root cause.

## Data notes (read this before judging the repo)

- The Linux cases are live: the commands really ran on this machine and
  the recorder captured real processes, pids and timestamps.
- The Windows cases are archived replays of earlier lab runs: stored JSON
  re-imported into Elasticsearch. Raw Sysmon event bodies were not
  archived, so the console rebuilds process trees from the persisted
  behavior records. Every Windows report says so.
- All of it is a controlled simulation. No real victims, no real
  infrastructure.

## Running it

```bash
cd docker/elastic
docker compose up -d          # Elasticsearch + Kibana
bash docker/elastic/start_kibana.sh   # start Kibana, import dashboards + saved searches
python3 lynx/capture_telemetry_recorder/import_lab_bundle.py   # replay stored cases
python3 lynx/backend_lynx_console/server.py               # Lynx API on :8000
cd lynx/frontend-react && npm run dev   # console on :5173
```

The console works fully offline: case summaries and briefings are
deterministic, no AI service required.

Kibana is the SIEM analyst UI for this lab: http://localhost:5601 (login
elastic, password in lynx/.env). It has the Discover data views, KQL saved
searches, five dashboards and the Elastic Security alert queue used for alert
triage. See [docker/elastic/README.md](docker/elastic/README.md) for the data
views, saved searches, snapshots and retention.

## Related projects

- [SigScope](https://github.com/boluwajioadepojuw/SigScope) - ATT&CK coverage gate for the Sigma rules in sigma-rules/ (runs in this repo's CI)
- [SplunkHarbor](https://github.com/boluwajioadepojuw/SplunkHarbor) - Splunk ingestion lab for the same Windows telemetry
- [IocVerdict](https://github.com/boluwajioadepojuw/IocVerdict) - IOC enrichment for the indicators these cases surface
- [DomainSieve](https://github.com/boluwajioadepojuw/DomainSieve) - NRD feed to Suricata rules on the gateway
- [ArpSieve](https://github.com/boluwajioadepojuw/ArpSieve) - ARP spoofing detection on the local segment

## Data flow

```mermaid
flowchart LR
    A[Sysmon - Windows endpoint] -->|EID 1/3/7/10/11/13| ES[(Elasticsearch)]
    B[Elastic Defend - Linux endpoint] -->|process/file/network events| ES
    C[Suricata on gateway] -->|EVE JSON| ES
    ES --> D[signal detector - 90 profiles + 10 syslog]
    D --> BEH[(lynx-behaviors)]
    BEH --> G[case grouper - host + 10min window]
    G --> CAS[(lynx-cases)]
    CAS --> LYNX[Lynx console - FastAPI + React]
    LYNX --> R[written investigation report]
    LYNX --> T[osTicket alert-to-ticket bridge]
```

1. Two independent telemetry paths land in Elasticsearch: endpoint (Sysmon
   on Windows, Elastic Defend on Linux) and network (Suricata EVE JSON).
2. The detector turns raw events into behaviors; the grouper bundles them
   into cases.
3. The console is where triage happens, and the reports and tickets are
   the written output of that triage.

## Troubleshooting

### Blank screen / white page

The Vite dev server can keep a stale module in its cache after many files are
edited while it is running. It then serves an empty module (for example
`ProcessTree.tsx`) and the React app fails before painting. Fix:

    fuser -k 5173/tcp
    rm -rf lynx/frontend-react/node_modules/.vite
    cd lynx/frontend-react && npm run dev -- --host 127.0.0.1

The app also has an error boundary now, so a render crash shows the stack
instead of a blank page.

### Case tabs are empty

The tabs read raw telemetry. On a fresh clone load the portable bundle:
`python3 lynx/capture_telemetry_recorder/import_lab_bundle.py`. The banner at
the top of each case and the empty state of the tab say what is missing.