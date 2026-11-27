# Playbook 08 — Network scan and reconnaissance

**Why L1 cares:** scanning is usually phase one. It is not damage, but it tells you someone is looking for a way in.
**ATT&CK:** T1046 (network service discovery), T1018 (remote system discovery), T1016 (network configuration discovery).

## What you see

- Suricata scan alert (for example SID 9000077 local SYN sweep).
- Many connections from one IP to many ports, or to many hosts.
- Nmap, masscan, nc port probes on a host.
- Internal commands: ping sweep, arp scan, netstat, ipconfig, whoami, systeminfo from one session.

## Step-by-step L1 checks

1. **Source IP.** Internal or external? Known scanner? Known partner?
2. **What did it scan?** How many ports, how many hosts, in what window.
3. **Was there a document or change?** Vulnerability scans must be scheduled and approved.
4. **What happened next?** Any exploit attempt, login, or file drop from the same IP?
5. **Internal recon.** One session running whoami, ipconfig, netstat, tasklist in a few minutes = suspicious.
6. **Target value.** Did it scan a critical host or a lab machine?
7. **Write the note:** source, targets, ports, count, window, next activity, decision.

**In this lab:** Suricata SID 9000077; Sigma rule for ping sweep; profiles nmap/port scan; IR-002 (26 NDR records).

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| External IP scanning many ports | Scheduled vulnerability scan with a change | Scan blocked by firewall |
| Internal host scanning several subnets | Monitoring tool doing discovery | Scanner test by the network team |
| Recon commands in one session, then lateral movement | Admin inventory script with a ticket | Blocked by policy |

## Decision

- **Close as false positive:** approved scan, documented window, known source.
- **Close as benign positive:** attack blocked, no follow-up activity. Recommend a block.
- **Escalate:** external scanning, or scanning plus any follow-up. Within 30 minutes.
- **Incident:** scanning followed by exploit or login attempts.

## Handoff pack for tier 2

1. Summary: who scanned, what, when, and what happened next.
2. Findings: source IP, targets, ports, signatures, counts.
3. Ruled out: approved scan, monitoring, internal tool.
4. Evidence: Suricata alert IDs, timestamps, flow records.
5. Recommendation: block the source, review firewall exposure, check targets for later activity.

## Real example in this repo

IR-002: Suricata SID 9000077 fired on an Nmap SYN sweep from the attacker host, 26 NDR records. The later connect scan produced no alert — a documented detection gap.

## Mistake to avoid

Do not close a scan alert just because it is only recon. Check what came after it in the next 30 minutes.
