# Operations playbooks

Simple-English triage playbooks for this lab. One page each. Written for a junior L1 analyst.

## Read in this order

1. [../TRIAGE_METHOD.md](../TRIAGE_METHOD.md) — the 7 steps and the decision table. Read this first.
2. Then one playbook per alert type, when that alert appears.

## The playbooks

| # | File | Alert type | ATT&CK |
| --- | --- | --- | --- |
| 01 | [01-phishing-email.md](01-phishing-email.md) | Phishing email | T1566.001, T1566.002, T1204.001 |
| 02 | [02-suspicious-powershell.md](02-suspicious-powershell.md) | Suspicious PowerShell | T1059.001, T1027, T1105 |
| 03 | [03-persistence.md](03-persistence.md) | Run key, task, service, cron | T1547.001, T1053.005, T1543.003 |
| 04 | [04-credential-access.md](04-credential-access.md) | LSASS, SAM, shadow, keys | T1003.001, T1003.002, T1003.008 |
| 05 | [05-many-failed-logins.md](05-many-failed-logins.md) | Brute force, password spray | T1110.001, T1110.003 |
| 06 | [06-file-dropped.md](06-file-dropped.md) | Suspicious file dropped | T1105, T1204.002 |
| 07 | [07-lateral-movement.md](07-lateral-movement.md) | RDP, SMB, PsExec | T1021.001, T1021.002 |
| 08 | [08-network-scan.md](08-network-scan.md) | Network scan, recon | T1046, T1018 |

## Each playbook has the same shape

- **Why L1 cares** — one line.
- **ATT&CK** — technique IDs.
- **What you see** — the signals.
- **Step-by-step checks** — what to open and what to look for.
- **Signals table** — true positive, false positive, benign positive.
- **Decision** — close, watch, escalate, incident, with time limits.
- **Handoff pack** — the five things tier 2 needs.
- **Real example** — from this lab.
- **Mistake to avoid** — the common error.

## How to practise (30 minutes per alert)

1. Pick one playbook.
2. Find the matching case in the console, or the matching hunt template.
3. Do the steps and write a real triage note.
4. Decide, then close or escalate in the console.
5. Compare your note with the good-note example in ../TRIAGE_METHOD.md.

## How this connects to the console

| Playbook step | Console action |
| --- | --- |
| Take the case | Actions panel, "Take case" |
| Write what you checked | Actions panel, "Add triage note" |
| Close with a reason | Actions panel, "Close case" (outcome + reason required) |
| Escalate | Actions panel, "Escalate to Tier 2" (pack required) |
| Ticket | Tickets tab, "open ticket" (you decide) |

## Attribution and honesty

The **structure** of these pages (what it looks like / L1 checks / TP-FP-BP / containment / evidence) was adapted from a publicly circulating SOC investigation reference of unknown provenance. Nothing was copied: every check, every decision rule and every example was written for this lab and validated against its data. Technique IDs come from the rules and profiles in this repository.

## Language

Written in simple English (B1) on purpose: short sentences, no idioms, every technical word explained once. An Italian version can be added the same way, one file per playbook.
