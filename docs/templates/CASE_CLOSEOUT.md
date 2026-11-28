# Case closeout record

Use this after a case is finished. One page, attached to the ticket.

## Header

| Field | Value |
|---|---|
| Case ID | CASE-xxx |
| osTicket number | |
| Date and time (UTC) | |
| Analyst | |
| Shift | 07-15 / 15-23 / 23-07 |
| Host / asset | |
| Severity | |
| Priority proposed | |
| Priority decision | CONFIRMED / CHANGED / not recorded |
| Priority reason (if changed) | |
| Priority confirmed by / at | |
| Data origin | live / replay |
| MITRE technique | |

## 1. What was alerted

One or two sentences. What detection fired, on which host, for which user or
process, in which time window.

## 2. What I checked

| Check | Result | Source |
|---|---|---|
| Process tree | | Lynx case view |
| Timeline / same window | | Lynx timeline |
| Raw events | | Raw events tab |
| Network / NDR | | Cross-layer tab |
| User context / recent changes | | Ticket notes, user |
| Similar past cases | | Case queue, intel panel |
| Priority proposal vs confirmation | | case fields, action log |

## 3. Decision

Outcome: FALSE_POSITIVE / BENIGN_ACTIVITY / TRUE_POSITIVE / DUPLICATE /
INSUFFICIENT_EVIDENCE

Reason, three to five lines maximum. State what was ruled out, not only what
was seen.

## 4. Actions taken

- Containment: none / blocked IP / isolated host / other
- Escalation: none, or Tier 2 handoff reference
- Ticket updates: note added, status changed
- Other actions:

If no containment was possible, say so. Do not imply an action was taken.

## 5. Follow-up

- Rule tuning needed: yes / no. If yes, which rule and why.
- Additional data needed:
- Reopen condition:

## 6. Ticket closure

- osTicket status: open / closed
- Ticket priority and SLA:
- Resolution note written in osTicket: yes / no
- Linked case and ticket reference:

## 7. Evidence

- Case link:
- Ticket link:
- Saved searches / queries used:
- Screenshots or exports:
