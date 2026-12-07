# SOCAtelier documentation

This folder holds the paperwork side of the lab: the records an L1 analyst
actually writes during and after a shift.

## Start here

| Document | What it is | Who uses it |
|---|---|---|
| [CASE_CLOSEOUT](templates/CASE_CLOSEOUT.md) | Closeout record for a finished case | L1 analyst |
| [SHIFT_HANDOVER](templates/SHIFT_HANDOVER.md) | End-of-shift handover | outgoing and incoming analyst |
| [DAILY_OPERATIONS_REPORT](templates/DAILY_OPERATIONS_REPORT.md) | Daily SOC/NOC report | shift lead / manager |
| [KPI](KPI.md) | Definitions and how to measure them | analyst, shift lead |
| [PRIORITY_AND_SLA](PRIORITY_AND_SLA.md) | How priority is proposed, confirmed, and mapped to ticket SLA | analyst, shift lead |
| [TICKETING_FLOW](TICKETING_FLOW.md) | How SOC, NOC and this project handle tickets, with flow diagrams | everyone |
| [DATA_QUALITY](DATA_QUALITY.md) | Severity/risk reconciliation, before-and-after values, remaining record gaps | analyst, reviewer |
| [DOMAIN_SIEVE_INTEGRATION](DOMAIN_SIEVE_INTEGRATION.md) | Generated DomainSieve rules staged into the Suricata gateway, with validation evidence | detection, platform |
| [KNOWN_LIMITATIONS](KNOWN_LIMITATIONS.md) | What this lab is not | everyone, before a demo |

## Worked examples

| Example | Based on |
|---|---|
| [CASE-CLOSEOUT-CASE-002](examples/CASE-CLOSEOUT-CASE-002.md) | closed false positive, ticket 212929 |
| [CASE-CLOSEOUT-CASE-003](examples/CASE-CLOSEOUT-CASE-003.md) | closed duplicate case, ticket 703195 |
| [CASE-CLOSEOUT-CASE-010](examples/CASE-CLOSEOUT-CASE-010.md) | closed true positive, ticket 503645 |
| [SHIFT-HANDOVER-2026-11-28](examples/SHIFT-HANDOVER-2026-11-28.md) | lab queue state on 28/11/2026 |
| [DAILY-REPORT-2026-11-28](examples/DAILY-REPORT-2026-11-28.md) | lab counters on 28/11/2026 |

## Where the raw records are

- **Case notes, actions and closures:** Lynx console, case view and Action Log
- **Tickets:** osTicket, SOC Tier 1 / SOC Tier 2 / NOC queues
- **Detection alerts and dashboards:** Kibana, Security -> Alerts
- **Investigation reports:** investigation-reports/ (IR and LIR reports)
- **Playbooks:** operations/playbooks/
- **Triage method:** operations/TRIAGE_METHOD.md
- **Workflow rules:** lynx/WORKFLOW.md

## Writing rules

- Write what you checked, what you saw, what you decided.
- If you did not check something, say so.
- Never close a case without an outcome and a reason.
- Times in UTC. Dates as DD/MM/YYYY.
- Link the ticket and the case, do not duplicate the whole evidence.
- Keep it short enough that the next analyst reads it.
