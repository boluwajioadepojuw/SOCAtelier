# Shift handover: 23-07, 28/11/2026

**Example based on the lab queue on 28/11/2026. The queue state is real; the
free text is illustrative.**

| Field | Value |
|---|---|
| Date | 28/11/2026 |
| Shift segment | 23-07 |
| Outgoing analyst | soc-l1 |
| Incoming analyst | next analyst |
| Time written (UTC) | 07:00 |

## Summary

- Open cases: 11
- Escalated cases: 2
- Closed during shift: 0
- Tickets needing update: check Tier 1 notes before the morning handover

No new cases were created during this shift. The queue is the same as the
previous handover.

## Open cases

| Case | Severity | Status | Owner | What was done | Next action |
|---|---|---|---|---|---|
| CASE-007 | CRITICAL | OPEN | unassigned | not started | triage first: largest open case |
| CASE-008 | CRITICAL | OPEN | unassigned | not started | triage after CASE-007 |
| CASE-009 | CRITICAL | OPEN | unassigned | not started | triage |
| CASE-012 | CRITICAL | OPEN | unassigned | not started | triage: credential access |
| CASE-014 | CRITICAL | OPEN | unassigned | not started | triage: collection chain |
| CASE-011 | HIGH | ESCALATED | boluwaji | Tier 2 handoff sent | wait for Tier 2 update |
| CASE-013 | HIGH | ESCALATED | unassigned | Tier 2 handoff sent | wait for Tier 2 update |
| CASE-004 | HIGH | OPEN | unassigned | not started | triage: replay case |
| CASE-005 | - | OPEN | unassigned | not started | check queue for severity |
| CASE-006 | - | OPEN | unassigned | not started | check queue for severity |
| CASE-001 | - | OPEN | unassigned | not started | check queue for severity |

## Escalations waiting

| Case | Ticket | Sent to | Sent at | What the next level has |
|---|---|---|---|---|
| CASE-011 | 916999 | SOC Tier 2 | not recorded | summary, findings, ruled out, evidence |
| CASE-013 | 536621 | SOC Tier 2 | not recorded | summary, findings, ruled out, evidence |

## Tickets to fix

- Tier 1 case tickets: confirm every ticket has a note before any closure.
- Three human tickets exist (phishing report, MFA push, shared drive outage).
  The shared drive ticket belongs to the NOC queue.

## Risks and things to watch

- The Windows VM can produce a burst of Sysmon alerts from maintenance
  scripts. Treat those as tuning noise until confirmed otherwise.
- The replay cases on win-soc-01 share windows. Before escalating, check
  whether the activity is already covered by another case.
- No NDR feed is live. Cross-layer evidence for new cases may be empty.

## Notes from the outgoing analyst

Queue is stable, no new cases. The two escalated cases are waiting on Tier 2.
Do not close replay cases as duplicates without checking CASE-002 first.

## Confirmation

- Incoming analyst read the handover: yes
- Time: 07:05
