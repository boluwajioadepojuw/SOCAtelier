# Daily operations report: 28/11/2026

**Example based on the lab counters on 28/11/2026. Counts are real; the free
text is illustrative.**

| Field | Value |
|---|---|
| Date | 28/11/2026 |
| Shifts covered | 07-15 / 15-23 / 23-07 (modelled in the console) |
| Analysts on shift | soc-l1 |
| Report prepared by | soc-l1 |

## Volumes

| Metric | Today | Notes |
|---|---|---|
| Cases opened | 0 | queue unchanged |
| Cases closed | 0 | |
| Cases escalated | 0 | two escalations waiting from earlier |
| Cases still open | 11 | 9 OPEN, 2 ESCALATED |
| Tickets created | 0 | 17 total in osTicket |
| Tickets closed | 0 | |
| Alerts reviewed | 64 | Kibana alerts from the live Windows VM |
| False positives | 0 | not closed yet; noise suspected |

## Queue state at end of day

| Status | Count |
|---|---|
| OPEN | 9 |
| INVESTIGATING | 0 |
| ESCALATED | 2 |
| CLOSED | 3 |

## Escalations

| Case | Ticket | Tier | Reason | Time |
|---|---|---|---|---|
| CASE-011 | 916999 | Tier 2 | persistence activity | earlier |
| CASE-013 | 536621 | Tier 2 | persistence activity | earlier |

No new escalations today.

## Incidents and notable activity

- Confirmed malicious activity: none new today.
- Attempted activity blocked: none.
- Phishing or user reports: none new today.
- NOC availability events: none recorded in the lab today.

## Noise and tuning

- Top firing rules today: PowerShell Script Dropped to Disk, Executable
  Dropped in Temp Directory, PowerShell Bypass Execution Policy.
- Source: live Windows VM maintenance scripts (diag.ps1, fix-wrapper.ps1,
  PowerShell policy test files).
- Proposed tuning: exclude the known maintenance file names from the
  file-drop rules, keep the rules enabled for other paths.
- Suppressions added: none yet.

## SLA and quality

- Tickets past due: not measured in this lab.
- Missing notes or closure reasons: check Tier 1 queue before morning.
- Tickets waiting for user reply: none.

## Follow-ups for tomorrow

1. Tune the three noisy Sysmon rules for VM maintenance scripts.
2. Instrument MTTA and MTTR using lynx-actions and case timestamps.
3. Confirm Tier 2 has the CASE-011 and CASE-013 handoff packs.

## Handover link

See the 23-07 shift handover for open work.
