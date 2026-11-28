# Case closeout: CASE-003

**Example worked from the lab on 28/11/2026. Counts and ticket are real; the free text is written as an example.**

| Field | Value |
|---|---|
| Case ID | CASE-003 |
| osTicket number | 703195 |
| Date and time (UTC) | 10/06/2026 17:39 |
| Analyst | soc-l1 |
| Shift | not recorded for replay cases |
| Host / asset | win-soc-01 |
| Severity | LOW |
| Data origin | replay (June dataset) |
| MITRE technique | not mapped on this case |

## 1. What was alerted

Lynx grouped 38 behaviours in the 17:00-17:00 window on win-soc-01 under
DISCOVERY and EXECUTION tactics. Highest severity was LOW, risk score 1,130.
The window and the process activity matched the June replay already handled
as CASE-002.

## 2. What I checked

| Check | Result | Source |
|---|---|---|
| Process tree | Same shell and reconnaissance chain as CASE-002 | Lynx case view |
| Timeline / same window | Activity stays inside the 17:00 window | Lynx timeline |
| Raw events | Not available for this replay case | Raw events tab |
| Network / NDR | No NDR evidence attached to this replay | Cross-layer tab |
| User context | Lab replay, no real user | Case metadata |
| Similar past cases | CASE-002 covers the same root cause | Case queue |

## 3. Decision

**DUPLICATE**

Same June replay chain as CASE-002: reconnaissance commands, no persistence,
no successful credential use. Keeping it open would create two tickets for one
root cause.

## 4. Actions taken

- Containment: none. Replay data, nothing to contain.
- Escalation: none.
- Ticket: closed as duplicate with a written reason.
- Other: linked the case to CASE-002 for the record.

## 5. Follow-up

- Rule tuning: no. The detection is correct; the duplicate comes from the
  replay window, not from the rule.
- Additional data: none required.
- Reopen condition: a new behaviour in the same window with persistence or
  credential access.

## 6. Ticket closure

- osTicket status: closed
- Resolution note: written
- Reason recorded in Lynx: "Same June replay chain as CASE-002 (recon commands,
  no persistence). Duplicate closure with CASE-002."

## 7. Evidence

- Case: CASE-003 in Lynx
- Ticket: osTicket #703195
- Related case: CASE-002
