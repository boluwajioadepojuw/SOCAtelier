# Case closeout: CASE-002

**Reconstructed from the real case, action-log and osTicket records on 28/11/2026. No details were added beyond those records.**

| Field | Value |
|---|---|
| Case ID | CASE-002 |
| osTicket number | 212929 |
| Case created (UTC) | 10/06/2026 17:39 |
| Case closed (UTC) | 28/11/2026 00:06:49 |
| Analyst on closure | boluwaji |
| Host | win-soc-lab |
| Severity / risk | LOW / 570 |
| Data origin | not recorded on the case |
| Priority confirmation | not recorded (closed before priority confirmation was implemented) |
| MITRE technique | not recorded |

## 1. What was alerted

Lynx grouped 21 behaviours in the 17:02-17:05 window on win-soc-lab under
EXECUTION and DISCOVERY tactics, highest severity LOW, risk score 570.

Case summary as stored:

> "win-soc-lab: 21 suspicious behaviors in the 17:02-17:05 window across
> DISCOVERY, EXECUTION, highest severity LOW. Worth a look in the queue."

## 2. What the record shows was checked

| Check | Recorded result | Source |
|---|---|---|
| Process activity | whoami, ipconfig, systeminfo | closure note |
| Account used | lab setup account | closure note |
| Baseline comparison | matched the benign baseline | closure note |
| Persistence | none found | closure note |
| Outbound traffic | none found | closure note |
| Process tree / raw events | no note stored on the case | case record |

## 3. Decision

**FALSE_POSITIVE**

Closure note as stored:

> "June replay recon (whoami, ipconfig, systeminfo) from the lab setup account.
> Matches the benign baseline; no persistence and no outbound traffic."

## 4. Actions in the record

| Time (UTC) | Action | Actor | Note |
|---|---|---|---|
| 30/10/2026 10:09 | ESCALATE | analyst | escalation to L2 - credential access suspected |
| 28/11/2026 00:06 | FALSE_POSITIVE | boluwaji | closure note above |

Record gap: the case was escalated on 30/10 and closed as a false positive on
28/11. No note in the record explains why the escalation was reversed.

## 5. Follow-up

- Tuning note: none recorded.
- Evidence attachments: none recorded.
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

The reply in the ticket is the standard closure reply. The specific closure
reason is in the case record, not in the ticket.

## 7. Evidence

- Case: CASE-002
- Ticket: osTicket #212929
- Actions: lynx-actions, CASE-002
