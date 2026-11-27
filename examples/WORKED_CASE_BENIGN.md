# Worked case — closing a benign case (example)

> What this is: the other half of L1 work, and the half the project never showed.
> An example case built from the measured benign window
> (examples/benign_window/FP_REPORT.md). Closing correctly is a decision with
> evidence, not a shrug.

| Field | Value |
| --- | --- |
| Case | CASE-EX-BENIGN (example, not in the queue) |
| Host | WIN-SOC-01 (asset criticality: high) |
| Behaviours | 4: whoami_execution, ipconfig_discovery, netstat_discovery, ping_sweep |
| Window | 09:12-09:14, normal working day |
| Risk | low (all LOW severity recon profiles) |

## What fired and why

<<F>>
09:12:04  whoami_execution   T1033  whoami /all
09:12:40  ipconfig_discovery T1016  ipconfig /all
09:13:10  netstat_discovery  T1049  netstat -ano
09:14:02  ping_sweep         T1018  ping -n 4 8.8.8.8
<<F>>

## Triage note (what I checked)

- **Parent process:** cmd.exe from the helpdesk admin session (same user as the
  assigned ticket "inventory refresh").
- **Order and pacing:** four commands in two minutes, human typing pace.
- **Network:** one ICMP to 8.8.8.8 (connectivity check), no external TCP, no
  download, no file writes.
- **Persistence:** none — no Run key, no scheduled task, no service.
- **Context:** asset is high criticality, so the decision is recorded, not assumed.

## Decision: close as false positive

| Question | Answer |
| --- | --- |
| Is the activity real? | Yes — the commands ran |
| Is it malicious? | No evidence: admin session, known task, no persistence, no external traffic |
| Does it need escalation? | No — nothing to scope, nothing to contain |
| What would change the decision? | Unusual parent process, external IP, file drop, Run key/task creation, credential access |

<<F>>bash
curl -X PATCH http://localhost:8000/api/cases/CASE-EX-BENIGN/status \
  -H 'Content-Type: application/json' -d '{
    "status": "CLOSED",
    "outcome": "FALSE_POSITIVE",
    "note": "whoami/ipconfig/netstat/ping eseguiti dalla sessione helpdesk per il ticket inventory refresh: nessuna persistenza, nessun traffico esterno oltre ICMP verso 8.8.8.8, nessuna scrittura su disco. Regole recon a bassa severita: contesto, non finding."
  }'
<<F>>

A closure without an outcome and a 20+ character reason is rejected by the API.
No ticket is opened for a closed false positive: the closure note is the record.

## Why this example matters

- It is the most frequent L1 decision (most alerts are benign).
- It shows the difference between "nothing bad happened" and "I verified nothing
  bad happened".
- It documents the escalation threshold, which is what an interviewer probes.
