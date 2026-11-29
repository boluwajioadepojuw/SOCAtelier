# Lynx L1 workflow

The console records **decisions**, not only detections. This is the loop the
L1 job is actually made of, and it is the loop a portfolio must show.

## States

| Status | Meaning | Allowed next |
|---|---|---|
| OPEN | New case, nobody owns it | INVESTIGATING, ESCALATED, CLOSED |
| INVESTIGATING | Analyst assigned, triage note in progress | ESCALATED, CLOSED |
| ESCALATED | Handed to tier 2 with an escalation pack | CLOSED |
| CLOSED | Decided, with outcome + written reason | (none) |

## Rules

1. **Ticket first.** A case has no osTicket ticket until the analyst clicks
   **Create ticket** (case header, Tickets tab, or `POST /api/cases/{id}/ticket`).
   Until that ticket exists the API blocks assign, notes, escalate and close:
   there is nothing to work a case against. With osTicket configured the ticket
   is real; without it the console stores a labelled local record.
2. A case is owned by exactly one analyst: `POST /api/cases/{id}/assign`.
3. Every check you make is a triage note: `POST /api/cases/{id}/notes`.
4. Escalating requires the tier-2 handoff pack:
   - summary (what happened, 20+ chars)
   - findings (what you observed)
   - ruled out (what you excluded — matters more than what you suspect)
   - evidence (case / behavior / report references)
5. Closing requires an outcome from `case_workflow.CLOSURE_OUTCOMES` and a
   note of at least 20 characters. There is no silent close.
6. Ticketing is **100% human**: a ticket exists only because an analyst asked
   for that specific case. There is no bulk export and no `--auto` flag.
   Setup + API-key repair: docker/osticket/README.md
7. Closure is **100% human**: the bridge only *reports* tickets closed upstream;
   it never changes a Lynx case status. Closing requires an outcome and a reason.
8. The analyst flow is: **create ticket -> assign owner -> write triage notes ->
   escalate or close**. The console shows the ticket number in the case header
   and links straight to the osTicket ticket.

## API summary

| Method | Path | Purpose |
|---|---|---|
| GET | /api/assets | Lab asset inventory (criticality) |
| POST | /api/cases/{id}/assign | Take ownership |
| POST | /api/cases/{id}/notes | Append triage note |
| PATCH | /api/cases/{id}/status | Lifecycle transition |
| POST | /api/cases/{id}/escalate | Escalate with handoff pack |
| POST | /api/cases/{id}/ticket | Open the osTicket ticket manually |

## Why this matters in an interview

"Show me an alert you closed as benign" and "what did you hand to tier 2" are
the two questions a help-desk-to-SOC candidate fails without this loop. The
queue priority is also business-aware now:
`priority = detection risk band x asset criticality` (`case_workflow.py`),
so a noisy case on a lab box no longer outranks a real one on a critical host.


## Priority and SLA

Priority is proposed by the process from detection severity x asset
criticality. The analyst confirms it in the ticket classification or changes
impact/urgency; a change needs a written reason. The ticket bridge uses the
confirmed priority, and the matching help topic sets the SLA
(P1 1h, P2 4h, P3 8h, P4 24h). Without a classification the ticket falls back
to the severity proposal. Classification can be done before opening the
ticket, so the ticket carries the confirmed priority. Details:
[PRIORITY_AND_SLA](../docs/PRIORITY_AND_SLA.md).

## After the case

The console records the decision. The paperwork that goes with it is in
[docs/](../docs/README.md):

- [Case closeout](../docs/templates/CASE_CLOSEOUT.md) for a finished case
- [Shift handover](../docs/templates/SHIFT_HANDOVER.md) at the end of the shift
- [Daily operations report](../docs/templates/DAILY_OPERATIONS_REPORT.md)
- [Priority and SLA](../docs/PRIORITY_AND_SLA.md)
- [Ticketing flow: SOC, NOC and this project](../docs/TICKETING_FLOW.md)
- [KPI definitions](../docs/KPI.md) (definitions now, measurement next)
- [Known limitations](../docs/KNOWN_LIMITATIONS.md) before any demo

Worked examples: [closed case](../docs/examples/CASE-CLOSEOUT-CASE-002.md),
[shift handover](../docs/examples/SHIFT-HANDOVER-2026-11-28.md) and
[daily report](../docs/examples/DAILY-REPORT-2026-11-28.md).
