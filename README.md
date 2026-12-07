# SOCAtelier

[![CI](https://github.com/boluwajioadepojuw/SOCAtelier/actions/workflows/ci.yml/badge.svg)](https://github.com/boluwajioadepojuw/SOCAtelier/actions/workflows/ci.yml)

SOCAtelier is the hub lab: telemetry comes in, detections create cases, cases
become tickets, and the work ends as a written report. The other repositories
plug into this one — SigScope measures the rules, DomainSieve supplies gateway
rules, SplunkHarbor is the second SIEM on the same telemetry.

The L1 loop is the point. The console exists to support the loop, not the other
way around.

## What this is, and what it is not

- It is the **hub of a home SOC**: Elastic and Kibana as the SIEM, one endpoint
  source, one network sensor, osTicket as the ticketing system and a written
  report as the output.
- It is a **single-machine lab**: live captures from this Linux machine and a
  Windows VM, plus archived replay data. There are no production clients.
- The **L1 workflow is real in the lab**: ticket-first, notes, priority and
  SLA, escalation with a handoff pack, closure with a written reason,
  shift handover and closeout.
- It is **not a production SOC**, not a multi-client managed service, and it
  does not perform real containment. Those limits are listed in
  [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).
- Some code, tests and documentation were produced with AI assistance and then
  reviewed, tested and corrected. The lab data and lab decisions are real.

## How to describe it

> "SOCAtelier è il mio laboratorio: i log entrano in Elastic, le regole
> generano alert, gli alert diventano casi, i casi diventano ticket e report.
> Gli altri repo si collegano lì: SigScope misura le regole, DomainSieve
> produce regole per Suricata, IocVerdict arricchisce i casi, SplunkHarbor è
> il secondo SIEM sugli stessi log."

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
    A->>T: open ticket (ticket-first) / escalate with handoff
    A->>C: write the investigation report
```

## The kernel

The minimum that makes this a SOC lab, not a dashboard collection:

1. SIEM up: Elasticsearch + Kibana, one endpoint enrolled
2. One telemetry source: Sysmon on Windows or Elastic Defend/auth logs on Linux
3. One network sensor: Suricata on mirrored traffic or replayed PCAPs
4. 10–15 detections mapped to ATT&CK and validated with Atomic Red Team
5. The loop proven once: alert → investigate → classify → osTicket ticket → written report

This repo has grown past the kernel. That is exactly why the validation ratio
matters more than the rule count, and why the console comes last.

## The four interfaces

| Interface | Repo | Status |
| --- | --- | --- |
| `sigma-rules/` | SigScope | **Real**: runs as the Sigma coverage gate in this repo's CI |
| DomainSieve rules (loader: `scripts/load_domain_sieve_rules.sh`) | DomainSieve | **Staged**: validated rules go into the vm-lab Suricata rules file; the live gateway needs the VM interface |
| `datasets/splunk-replay/` | SplunkHarbor | **Real**: the same Windows captures replay through SplunkHarbor |
| `investigation-reports/` + alert intake | IocVerdict / ArpSieve | **Not wired**: reports exist, but IOC enrichment and ARP alerts are not ingested into cases yet |

The first three are real or staged today. The fourth is the remaining wire.

## What is inside

- Elasticsearch 8.17 + Kibana 8.17 as the SIEM core: 732k ECS log documents,
  29.8k Suricata NDR events, 1,442 prebuilt detection rules (98 enabled),
  2,847 alerts and five imported Kibana dashboards. Full setup and usage:
  [docker/elastic/README.md](docker/elastic/README.md)
- Suricata on the gateway for network detection (lab rule SID 9000077 for
  internal RFC1918 SYN sweeps, which the stock ET ruleset ignores)
- Sysmon (Windows) and Elastic Defend (Linux) endpoint telemetry
- osTicket as the ticketing system — the same loop a real SOC L1 works every
  day (closeout and handover templates in [docs/](docs/README.md)). Real
  osTicket setup and the API-key repair
  (the 401 that breaks ticketing): [docker/osticket/README.md](docker/osticket/README.md).
  Ticketing and closure are **human-owned**:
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

- Lynx console (FastAPI + React), intentionally the last item: it is a
  software project inside the lab that supports the loop above. Case queue,
  process trees, cross-layer timeline, hunt templates, action trail and a
  deterministic phishing triage tab.

## Detection content

Validation first: 12/12 executed Atomic Red Team techniques are covered by
rules, and 9/12 produced live behaviour detections (75%; 358 behaviours).
The three gaps are documented. This is the headline; the rule count below is
the library, not a coverage claim.

- 97 detection rules mapped to MITRE ATT&CK: 88 Sysmon, 5 Suricata and
  4 Zeek (detection-rules/lynx-detection-rules.ndjson)
- 29 Sigma rules, portable versions of the same detections (sigma-rules/),
  checked in CI by [SigScope](https://github.com/boluwajioadepojuw/SigScope): ATT&CK coverage gate + JSON/HTML/badge artifact
- operational procedures for the L1 loop in [operations/](operations/): triage SOP, escalation matrix, shift handover (template + example), ticket classification, knowledge base
- SOC L1 ticket pack in [tickets/](tickets/): 8 triage tickets, 3 closeouts, an escalation pack, a shift handover, a daily report and KPI definitions
- detections exercised with Atomic Red Team runs
- Splunk detections exercised end to end: datasets/splunk-replay/ replays
  real Mordor Windows captures (plus a labeled 4625 burst) through the
  SplunkHarbor lab; the five standalone SPL detections fire, and the lab has
  six scheduled rules - evidence in
  [datasets/splunk-replay/README.md](datasets/splunk-replay/README.md)

## Benchmark

The Atomic Red Team stress run (10/06/2026, 330 atomics, 708 behaviors) is
measured against the rule set in CI on every push:

- 12 of 12 executed techniques covered by detection rules (100 percent)
- 9 of 12 executed techniques produced live behavior detections (75 percent,
  358 behaviors)
- remaining evidence work: re-run the three techniques that produced no
  behaviors (T1049, T1003.001, T1112) through the live pipeline

The benchmark artifacts (report and coverage matrix) are generated by the
benchmark script in this repo and are not committed.
Regenerate with `python3 lynx/benchmark_coverage/benchmark_coverage.py`.

## Incident reports

investigation-reports/ has fourteen write-ups: six Windows cases
(case-IR-001..006), an early ticket-bridge report (IR-007, legacy), and seven Linux runs
(LIR-001..007). Each one follows a single alert from detection to the
full kill chain, correlates EDR and NDR telemetry, and ties every step to
its ATT&CK technique. The report shape is documented in
[TEMPLATE.md](investigation-reports/TEMPLATE.md), including the
deduplication section that maps behaviors back to their root cause.

## Data notes (read this before judging the repo)

- The six June Windows cases (CASE-001..006) came from a live Atomic Red
  Team run, but the shipped case evidence is an archived replay: raw Sysmon
  bodies were not fully archived, so process trees are rebuilt from the
  persisted behaviour records.
- The October win-soc-01 cases are live-lab captures: CASE-011 and CASE-013
  include raw process and NDR documents; CASE-010 and CASE-012 are
  behaviour-only/partial. The case banner shows the origin and raw/NDR counts.
- The Linux cases are live: the commands really ran on this machine and the
  recorder captured real processes, pids and timestamps.
- All of it is a controlled simulation. No real victims and no real
  infrastructure.

## Screenshots

Captured from the live console on 07/12/2026 with the current dataset
(14 cases).

- [Case queue](screenshots/01-Case_Board.png)
- [Case selected - process tree](screenshots/02-Case_Process_Tree.png)
- [Cross-layer corroboration](screenshots/03-Cross_Layer.png)
- [Raw events](screenshots/04-Raw_Events.png)
- [Timeline](screenshots/05-Timeline.png)
- [Detection logic](screenshots/06-Detection_Logic.png)
- [Coverage map](screenshots/06-Coverage_Map.png)
- [Action log](screenshots/07-Action_Log.png)
- [Priority proposal and acceptance](screenshots/08-Priority_SLA.png)

The [SOC L1 ticket pack](tickets/README.md) has the osTicket queue and ticket
screenshots for the eight worked tickets.

### Ticket pack evidence

![osTicket queue](tickets/screenshots/osticket-queue.png)
*osTicket queue: 14 open tickets with priority, assignee, SLA and flags.*

![Phishing ticket](tickets/screenshots/osticket-phishing.png)
*Real phishing ticket from the lab osTicket instance.*

![Credential access ticket](tickets/screenshots/osticket-credential-access.png)
*Credential-access ticket linked to CASE-012.*

![NOC ticket](tickets/screenshots/osticket-shared-drive.png)
*NOC / service desk example.*


## Documentation

The paperwork side is in [docs/](docs/README.md): case closeout, shift handover,
daily SOC/NOC report, priority/SLA definitions, ticketing flow diagrams,
data-quality reconciliation, KPI definitions and known limitations, with
worked examples from this lab. The raw records live in the console (notes, action log),
osTicket (tickets) and Kibana (alerts).

## Running it

```bash
cd docker/elastic
docker compose up -d          # Elasticsearch + Kibana
bash docker/elastic/start_kibana.sh   # start Kibana, import dashboards + saved searches
python3 lynx/capture_telemetry_recorder/import_lab_bundle.py   # replay stored cases
python3 lynx/backend_lynx_console/server.py               # Lynx API on :8000
cd lynx/frontend-react && npm run dev   # console on :5173
```

Core triage, deterministic case summaries and briefings work offline without
an AI service. The optional briefing/copilot endpoints use a local Ollama
model and are advisory only: they never score, label or close a case.

Kibana is the SIEM analyst UI for this lab: http://localhost:5601 (login
elastic, password in lynx/.env). It has the Discover data views, KQL saved
searches, five dashboards and the Elastic Security alert queue used for alert
triage. See [docker/elastic/README.md](docker/elastic/README.md) for the data
views, saved searches, snapshots and retention.

## Related projects (separate repos)

These are separate repositories, not one product. They cover the same
blue-team work from different angles:

- [SigScope](https://github.com/boluwajioadepojuw/SigScope) - ATT&CK coverage
  gate for the 29 Sigma rules in this repo. This is the one real integration:
  it runs in this repo's CI.
- [SplunkHarbor](https://github.com/boluwajioadepojuw/SplunkHarbor) - a separate
  Splunk lab with the same detection and triage discipline. Cross-SIEM
  comparison, not a shared deployment.
- [IocVerdict](https://github.com/boluwajioadepojuw/IocVerdict) - separate IOC
  enrichment and scoring tool. It could feed an intel panel, but today it is
  not wired into the console.
- [DomainSieve](https://github.com/boluwajioadepojuw/DomainSieve) - NRD feed to
  Suricata rules pipeline. The generated rules can be staged into this lab's
  vm-lab gateway with scripts/load_domain_sieve_rules.sh. Staging is manual,
  not automatic.
- [ArpSieve](https://github.com/boluwajioadepojuw/ArpSieve) - separate
  ARP-spoofing monitor on the local segment. Its alerts are not ingested by
  this lab.

SigScope is the only real automated integration (CI coverage gate).
DomainSieve is a manual staging step into the gateway. The other tools are
separate labs; I do not claim they are one platform.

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
    LYNX --> T[osTicket ticket - opened manually, ticket-first]
```

1. Two independent telemetry paths land in Elasticsearch: endpoint (Sysmon
   on Windows, Elastic Defend on Linux) and network (Suricata EVE JSON).
2. The detector turns raw events into behaviors; the grouper bundles them
   into cases.
3. The console is where triage happens. The analyst opens the osTicket
   ticket manually (ticket-first), writes the notes and either closes with a
   reason or escalates with a handoff pack; the reports are the written output.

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