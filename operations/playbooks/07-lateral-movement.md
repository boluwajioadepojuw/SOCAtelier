# Playbook 07 — Lateral movement (RDP, SMB, PsExec, remote service)

**Why L1 cares:** lateral movement means the attacker already has one account and is looking for the next machine.
**ATT&CK:** T1021.001 (RDP), T1021.002 (SMB/PsExec), T1570 (lateral tool transfer), T1078 (valid accounts).

## What you see

- Remote logon type 3 (network) or type 10 (RDP) from a workstation to a server.
- PsExec, smbexec, wmic, winrs, sc.exe creating a service on a remote host.
- Admin shares (C$, ADMIN$) accessed at a strange time.
- One account logging in to many hosts in a short time.

## Step-by-step L1 checks

1. **Source and destination.** Which host did it come from? Is that normal for this user?
2. **Logon type and time.** Remote logon at 03:00 by a helpdesk user is not normal.
3. **Account.** Admin account? Service account? A normal user account used for admin work is a red flag.
4. **Method.** RDP session, SMB share, service creation, scheduled task on the remote host.
5. **Tool.** Is PsExec or a similar tool present? Is it part of a documented admin toolkit?
6. **Pattern.** One host or many? Same account or many accounts?
7. **What happened on the destination?** New process, new file, new persistence.
8. **Write the note:** source, destination, account, method, tool, time, decision.

**In this lab:** profile psexec_lateral, rdp_initiated; Sigma rules for PsExec and RDP; IR-002/IR-005 chain.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| PsExec from a workstation to a server at night | Admin doing documented maintenance | Attack blocked by firewall |
| One account logs in to 10 hosts in 10 minutes | SCCM, backup, vulnerability scanner with credentials | Test from the security team |
| New service with a binary in Temp on the remote host | Software deployment with a change ticket | Detection from EDR isolation |

## Decision

- **Close as false positive:** documented admin task, known tool, known time window, one host.
- **Escalate:** unknown tool, strange hour, admin share use, or several hosts. Within 30 minutes.
- **Incident:** many hosts, or data access after the movement.

## Handoff pack for tier 2

1. Summary: account, source, destination, method, time.
2. Findings: logon events, tool, service or task created, files on the destination.
3. Ruled out: maintenance, SCCM, scanner, documented change.
4. Evidence: logon event IDs, hostnames, timestamps, process lines.
5. Recommendation: disable the account, isolate hosts, hunt the same account everywhere.

## Real example in this repo

The pssexec_lateral profile (T1021.002) and the Kibana rule "PsExec Lateral Movement". In IR-002 the same ParentProcessGuid links recon commands to the later chain — a useful pivot.

## Mistake to avoid

Do not look only at the destination. The source tells you who started it, and the account tells you what is compromised.
