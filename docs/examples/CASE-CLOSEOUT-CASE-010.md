# Case closeout: CASE-010

**Reconstructed from the real case, action-log and osTicket records on 28/11/2026. No details were added beyond those records.**

| Field | Value |
|---|---|
| Case ID | CASE-010 |
| osTicket number | 503645 |
| Case created (UTC) | 30/10/2026 10:30 |
| Case closed (UTC) | 28/11/2026 00:06:49 |
| Analyst on closure | boluwaji |
| Host | win-soc-01 |
| Severity / risk | MEDIUM / 1,450 |
| Data origin | not recorded on the case |
| Priority confirmation | not recorded (closed before priority confirmation was implemented) |
| MITRE technique | not recorded |

## 1. What was alerted

Lynx grouped 23 behaviours in the 07:26-07:29 window on win-soc-01 under
EXECUTION and DISCOVERY tactics, highest severity MEDIUM, risk score 1,450.

Case summary as stored:

> "win-soc-01: 23 suspicious behaviors in the 07:26-07:29 window across
> EXECUTION, highest severity MEDIUM. Worth a look in the queue."

## 2. What the record shows was checked

| Check | Recorded result | Source |
|---|---|---|
| Recon activity | win-soc-01 recon | closure note |
| Persistence | run-key persistence in the same 23-behaviour cluster | closure note |
| Specific evidence | closure note says "evidence is in the case notes" | closure note |
| Case triage notes | none stored on the case | case record |
| Process tree / raw events | no note stored on the case | case record |

Record gap: the closure note points to case notes for the evidence, but the
case record has no triage notes attached. The specific artefacts are therefore
not in this closeout.

## 3. Decision

**TRUE_POSITIVE**

Closure note as stored:

> "Confirmed malicious: win-soc-01 recon plus run-key persistence in a
> 23-behaviour cluster. Evidence is in the case notes."

## 4. Actions in the record

| Time (UTC) | Action | Actor | Note |
|---|---|---|---|
| 28/11/2026 00:06 | CONFIRMED_MALICIOUS | boluwaji | closure note above |

No containment action is recorded on the case.

## 5. Follow-up

- Evidence attachment: missing. The next step is to attach the run-key
  registry event and the recon command list to the case and the ticket.
- Tuning note: none recorded.
- Reopen condition: not recorded.

## 6. osTicket record

| Field | Value |
|---|---|
| Status | closed (status id 3) |
| Department | SOC - Tier 1 |
| Help topic | Security alert triage |
| SLA | P3 - Medium (8 hours) |
| Priority | normal |
| Requester | Lynx Detection |
| Ticket created / closed | 05/11/2026 21:07:07 (both) |
| Thread | initial detection message + analyst reply by Boluwaji Adepoju, 05/11/2026 21:47:07 |

The ticket is closed but the evidence the closure note refers to is not in the
ticket thread.

## 7. Record correction

On 07/12/2026 the case risk was recomputed from its 23 behaviour records:
725 -> 1,450. The original osTicket ticket body still shows 725 because that
is the historical ticket. The case document, this closeout and the action log
now show the corrected value. See [DATA_QUALITY](../DATA_QUALITY.md).

## 8. Evidence

- Case: CASE-010
- Ticket: osTicket #503645
- Actions: lynx-actions, CASE-010
