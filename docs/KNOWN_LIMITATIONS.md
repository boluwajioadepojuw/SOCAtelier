# Known limitations

This is a lab. Read this before presenting it as production experience.

## Data

- The six June Windows cases came from a live Atomic Red Team run, but the
  shipped evidence is archived replay: raw Sysmon bodies were not fully
  archived, so some process trees are rebuilt from behaviour records.
- The October win-soc-01 cases are live-lab captures. CASE-011 and CASE-013
  include raw process and NDR documents; CASE-010 and CASE-012 are
  behaviour-only/partial.
- Linux cases were recorded live on this machine.
- The lab bundle can restore the dataset without the original Docker volume.
- Kibana alert counts are historical plus a small live feed from the Windows
  VM; they are not a production alert stream.

## Scope

- Single tenant, single lab environment. No multi-client separation.
- No real containment: no host isolation, no firewall change, no EDR response
  action. Containment steps in reports are documented decisions, not executed
  production actions.
- Historical tickets and reports may cite severity or risk values from before
  the 07/12/2026 reconciliation. The case documents and action log hold the
  corrected values; old tickets are not silently rewritten.
- Procedure steps in the briefing panel are guidance. Clicking one opens the
  matching view; it does not execute the step. Every real action (assign, note,
  ticket, escalate, close) is a separate human action recorded in the action
  log.
- No real 24x7 staffing. Shift segments exist in the console to model handover.
- No email ingestion, no client portal integration beyond osTicket.

## Monitoring and response

- Elasticsearch is a single node with security enabled and HTTP TLS disabled.
  Cluster health is yellow because replicas cannot be assigned on one node.
- Detection content is 97 custom rules plus Elastic prebuilt rules. Most
  prebuilt rules are disabled on purpose.
- Alert noise exists: the live Windows VM generated 64 alerts in about an
  hour from benign maintenance scripts. Tuning is a known next step.
- No measured MTTA, MTTR or SLA history yet. The data sources are there; the
  reporting is not.
- osTicket's JSON API creates tickets but has no update endpoint in this build.
  A priority changed after the ticket exists is recorded in Lynx, but the
  ticket priority must be updated manually in osTicket until a two-way ITSM
  connector exists.

## Documentation

- IR-007 is a legacy report from the early automatic-ticket design. The current
  workflow is ticket-first; do not present IR-007 as current.
- Some older IR/LIR reports describe earlier simulations, not the current
  14-case dataset.

## How to present it

Say "SOC lab on the Elastic Stack with a custom investigation console and
osTicket". Do not say "SIEM" or "production SOC".
