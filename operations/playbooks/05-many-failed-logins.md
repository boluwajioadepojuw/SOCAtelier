# Playbook 05 — Many failed logins (brute force / password spray)

**Why L1 cares:** password guessing is one of the most common alerts. Most are noise. A few are the start of a real intrusion.
**ATT&CK:** T1110.001 (password guessing), T1110.003 (password spray).

## What you see

- Many logon failures for one user, or a few failures for many users.
- Source IP unusual: foreign country, new VPN, hosting provider.
- Alternating success after failures.
- On Linux: sshd "Failed password" lines. On Windows: 4625. On the wire: Suricata connection burst.

## Step-by-step L1 checks

1. **Count.** How many failures? In what time window? Which user or users?
2. **Source.** Internal IP or external? Known VPN or partner? Country? Is it in threat-intel lists?
3. **Was there a success?** This is the key question. Failures alone are noise. Failure then success is serious.
4. **Target accounts.** Administrator, root, service accounts: more serious. Normal user: less.
5. **MFA.** Were there MFA prompts or failures? Did the user approve one by accident?
6. **Is this expected?** Old password on a phone, a scanner, a monitoring tool, a partner integration.
7. **Ask the user** if internal, before you disable anything.
8. **Write the note:** count, window, source, target, success yes/no, MFA, decision.

**In this lab:** Linux auth profiles and the SSH/brute-force scenario (LIR-006); Suricata alerts for connection bursts.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| Many failures + success from a new IP | User with old password on a phone, retrying | Attack blocked, no success |
| Spray: 1-2 attempts across many users | Vulnerability scanner, monitoring agent | Lockout caused by a user typo storm |
| Failure burst + later lateral movement | Partner system with a wrong config | Test by the security team |

## Decision

- **Close as false positive:** known source, known cause, no success, and the user or owner confirms.
- **Close as benign positive:** real attack, blocked, no success. Recommend a block.
- **Escalate:** success after failures, or admin account targeted, or traffic from a hostile source. Within 30 minutes.
- **Incident:** successful login + suspicious activity after it.

## Handoff pack for tier 2

1. Summary: failures, window, source, target, success yes/no.
2. Findings: source IPs, users, timestamps, MFA events, sign-in location.
3. Ruled out: scanner, partner, user phone, monitoring.
4. Evidence: log lines or events, count, first and last timestamp.
5. Recommendation: block source, reset the user, force MFA re-registration if success.

## Real example in this repo

CASE-014 / IR-007: 28 failed root logins from one source in 42 seconds. L1 checked that no login succeeded, blocked the source and closed. Also LIR-006: 8 SSH attempts with different usernames from the lab machine itself — a probe, not a real attack.

## Mistake to avoid

Do not disable an account in the first minute. Confirm the cause first. A locked service account can stop the business.
