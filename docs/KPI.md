# SOC/NOC KPIs

This page defines the numbers we track. Today the lab does not have a KPI
history yet; these are the definitions and the data source for each one.

## Service metrics

| KPI | Definition | Source |
|---|---|---|
| Cases opened | count of new cases in the period | lynx-cases, created_at |
| Backlog | open cases at end of period | lynx-cases, status |
| Escalation rate | escalated cases / cases opened | lynx-cases, status and escalated_at |
| Alert-to-ticket time | ticket created_at minus case created_at | lynx-cases + osTicket |
| MTTA | average time from case created_at to first assignment or first case action | lynx-actions, first ASSIGN or NOTE |
| MTTR | average time from case created_at to closed_at | lynx-cases, closed_at |
| SLA compliance | closed tickets with closed <= duedate / closed tickets | osTicket duedate and closed |
| False-positive rate | FALSE_POSITIVE closures / closed cases | lynx-cases, closure_outcome |
| Reopen rate | reopened cases / closed cases | needs a reopen event; not implemented |
| Ticket quality | % closed tickets with a written reason and a linked case | osTicket + lynx-cases |

## How to read them

- MTTA and MTTR are averages; a single P1 can hide behind many easy P4s. Also
  report the median and the count.
- SLA compliance must use the priority matrix (severity x asset criticality),
  not the raw severity.
- False-positive rate is only meaningful with a labelled baseline. Changing the
  rules changes the denominator.
- Do not report a KPI without the period and the data source.

## Current lab baseline (not a KPI history)

On 28/11/2026 the lab had:

- 14 cases: 9 OPEN, 2 ESCALATED, 3 CLOSED
- 17 osTicket tickets: 14 SOC Tier 1, 2 SOC Tier 2, 1 NOC
- 97 custom detection rules enabled, plus Elastic prebuilt rules
- 2,800+ detection alerts in the historical Kibana dataset

These are snapshot counts, not measured service levels. MTTA and MTTR have not
been instrumented yet; that is the next step.

## Reporting rhythm

- During shift: update ticket notes and case actions.
- End of shift: shift handover record.
- Daily: daily operations report.
- Weekly: KPI table with counts, medians and exceptions.
- Monthly: trends, tuning decisions, top noisy rules.
