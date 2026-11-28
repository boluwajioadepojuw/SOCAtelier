# Priority and SLA: how they are set

The tool proposes the priority. The analyst confirms it or changes it. The
ticket then carries the matching priority and SLA. This document is the rule
book for that flow.

## 1. The process proposes

Inputs:

- detection severity from the case
- asset criticality from the asset inventory

The proposal uses the same impact x urgency idea as the ticket classification:

| Asset criticality | Detection severity | Proposed |
|---|---|---|
| high | HIGH or CRITICAL | P1 |
| high | MEDIUM | P2/P3 |
| medium | HIGH | P2 |
| low / unknown | LOW | P4 |

The console computes this locally, so the analyst starts from a number instead
of guessing.

## 2. The analyst confirms or changes

Where in Lynx: open a case, open the intel panel, go to **Actions** and find
**Ticket classification**. The panel shows the process proposal, for example
"Proposed: P1 (HIGH x HIGH)", with an **Accept proposal** button.

The recommended order is: review the proposal -> accept or change it -> then
create the ticket. Classification is not one of the ticket-first triage
actions; it can be done before the ticket so the ticket carries the priority.
If the ticket already exists, a later change is recorded in Lynx but cannot be
pushed to osTicket by the current API.

In the case view, Ticket classification:

- category
- impact
- urgency

The tool computes priority from impact x urgency:

| Impact | Urgency | Priority | Response target |
|---|---|---|---|
| HIGH | HIGH | P1 | 15 min |
| HIGH | MEDIUM or MEDIUM/HIGH | P2 | 60 min |
| MEDIUM | MEDIUM or LOW/HIGH | P3 | 240 min |
| anything lower | LOW | P4 | 480 min |

The analyst can accept the proposal (CONFIRMED) or choose a different
impact/urgency (CHANGED). A change requires a written reason. The case stores:

- priority
- priority_proposed
- priority_decision (CONFIRMED or CHANGED)
- priority_reason
- priority_confirmed_by
- priority_confirmed_at

The action log gets a note with the decision. Nothing is silent.

## 3. The ticket follows the confirmed priority

The osTicket API cannot set an SLA directly. Department and SLA come from the
help topic. So there is one help topic per priority:

| Priority | Help topic | SLA | osTicket priority |
|---|---|---|---|
| P1 | Security alert triage P1 | 1 hour | emergency |
| P2 | Security alert triage P2 | 4 hours | high |
| P3 | Security alert triage P3 | 8 hours | normal |
| P4 | Security alert triage P4 | 24 hours | low |

The bridge logic:

1. If the case has an analyst-confirmed priority, use it.
2. Otherwise fall back to severity:
   CRITICAL -> P1, HIGH -> P2, MEDIUM -> P3, LOW -> P4.
3. Select the matching help topic and priority.
4. The ticket subject and body state whether the priority was analyst
   confirmed or a severity fallback.

## 4. Verified on 28/11/2026

Three test cases were run and removed after the test:

| Case | Severity | Classification | Result |
|---|---|---|---|
| CASE-TEST-PRI-A | HIGH on high-criticality host | HIGH/HIGH -> P1, no reason needed | CONFIRMED; ticket got topic P1, SLA 1h, priority emergency |
| CASE-TEST-PRI-B | LOW on unknown asset | none | fallback P4; ticket got topic P4, SLA 24h, priority low |
| CASE-TEST-PRI-C | LOW on high-criticality host | HIGH/HIGH -> P1, reason written | CHANGED from proposed P3 to P1; ticket got topic P1, SLA 1h, priority emergency |

A change without a reason was rejected with:

> "priority changed from P3 to P1; write a reason (5+ characters)"

## 5. What the closeout records

The closeout template has a priority block:

- proposed priority
- confirmed or changed
- reason if changed
- who confirmed and when
- ticket priority and SLA

If the priority was never confirmed at closure time, the closeout says
"not recorded". It does not invent a decision.

## 6. Known limitation

osTicket's JSON API creates tickets but has no update endpoint in this build.
If the analyst changes the priority after the ticket already exists, the change
is recorded in Lynx and the action log, but the ticket priority must be updated
manually in osTicket (or by a future ITSM write integration). The correct
long-term design is a two-way ITSM connector.

## 7. Interview wording

> "Il processo propone la priorità in base a severità e criticità dell'asset.
> In classificazione io la confermo o la cambio; se la cambio devo scrivere il
> motivo. Il ticket usa la priorità confermata e il topic con lo SLA
> corrispondente: P1 un'ora, P2 quattro ore, P3 otto ore, P4 ventiquattro ore.
> Se non c'è classificazione, il ticket usa la severità come fallback."
