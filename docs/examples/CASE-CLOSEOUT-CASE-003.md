# Case closeout: CASE-003

**Reconstructed from the real case, action-log and osTicket records on 28/11/2026. No details were added beyond those records.**

| Field | Value |
|---|---|
| Case ID | CASE-003 |
| osTicket number | 703195 |
| Case created (UTC) | 10/06/2026 17:39 |
| Case closed (UTC) | 28/11/2026 00:06:49 |
| Analyst on closure | boluwaji |
| Host | win-soc-lab |
| Severity / risk | LOW / 1,130 |
| Data origin | not recorded on the case |
| Priority confirmation | not recorded (closed before priority confirmation was implemented) |
| MITRE technique | not recorded |

## 1. What was alerted

Lynx grouped 38 behaviours in the 17:00-17:00 window on win-soc-lab under
EXECUTION and DISCOVERY tactics, highest severity LOW, risk score 1,130.

Case summary as stored:

> "win-soc-lab: 38 suspicious behaviors in the 17:00-17:00 window across
> DISCOVERY, EXECUTION, highest severity LOW. Worth a look in the queue."

## 2. What the record shows was checked

| Check | Recorded result | Source |
|---|---|---|
| Root cause | same June replay chain as CASE-002 | closure note |
| Commands | reconnaissance commands | closure note |
| Persistence | none | closure note |
| Process tree / raw events | no note stored on the case | case record |

## 3. Decision

**DUPLICATE**

Closure note as stored:

> "Same June replay chain as CASE-002 (recon commands, no persistence).
> Duplicate closure with CASE-002."

## 4. Actions in the record

| Time (UTC) | Action | Actor | Note |
|---|---|---|---|
| 28/11/2026 00:06 | RESOLVED | boluwaji | duplicate closure note above |

## 5. Follow-up

- Tuning note: none recorded.
- Why the two cases were grouped separately is not explained in the record.
  The duplicate decision relies on the June replay window and the command
  chain, not on a stored comparison.
- Reopen condition: not recorded.

## 6. osTicket record

| Field | Value |
|---|---|
| Status | closed (status id 3) |
| Department | SOC - Tier 1 |
| Help topic | Security alert triage |
| SLA | P4 - Standard (24 hours) |
| Priority | low |
| Requester | Lynx Detection |
| Ticket created / closed | 05/11/2026 21:59:34 (both) |
| Thread | initial detection message + analyst reply by Boluwaji Adepoju, 05/11/2026 22:39:34 |

The reply in the ticket is the standard closure reply. The specific
duplicate reason is in the case record.

## 7. Evidence

- Case: CASE-003
- Ticket: osTicket #703195
- Related case: CASE-002
- Actions: lynx-actions, CASE-003
