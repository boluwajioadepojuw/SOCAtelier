# Playbook 03 — Persistence (Run key, scheduled task, service, cron)

**Why L1 cares:** persistence means the attacker comes back after a reboot. It is the step that turns an incident into a long incident.
**ATT&CK:** T1547.001 (Run keys), T1053.005 (scheduled task), T1543.003 (service), T1053.003 (cron).

## What you see

- New value in HKCU or HKLM Run / RunOnce.
- New scheduled task, often with a strange name (WindowsUpdate, SystemHealthCheck).
- New service with a binary in Temp or AppData.
- Linux: new crontab entry, new systemd unit, new line in .bashrc, new authorized_keys.

## Step-by-step L1 checks

1. **What was created?** Exact path, exact name, exact value.
2. **What does it run?** Read the value or the task action. Is it a normal program, a script, an encoded command?
3. **Who created it?** User and process. An installer is normal. cmd.exe or powershell.exe starting it is not.
4. **When?** Installation window or strange hour?
5. **Is it known software?** Check the path and the signature. Temp and AppData are suspicious.
6. **Check the binary.** Hash and path. Is it signed? Is it in a normal folder?
7. **Linux:** read the cron line or unit file. Check the script it runs.
8. **Write the note:** what, where, what it runs, who, when, decision.

**In this lab:** hunt templates HT-04 (scheduled tasks) and HT-05 (Run keys); Linux profiles for cron and systemd.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| Run key to a Temp script or hidden PowerShell | MSI installer writing a vendor Run key | Persistence created by a test tool |
| Task that runs base64 or a downloaded file | Software update task with a signed path | Blocked by policy before it ran |
| Service binary in AppData or Temp | Admin script with a change ticket | Created by the security team |

## Decision

- **Close as false positive:** signed installer, documented change, normal path, no execution.
- **Escalate:** persistence points to a script or a strange path, or a hidden PowerShell command. Escalate within 30 minutes.
- **Incident:** persistence on several hosts, or it has already run.

## Handoff pack for tier 2

1. Summary: what kind of persistence, where, what it runs.
2. Findings: registry path or task name, command, creator process, binary hash.
3. Ruled out: installer, update, documented change.
4. Evidence: timestamps, host, user, the raw event.
5. Recommendation: remove persistence after approval, check for the same pattern on other hosts.

## Real example in this repo

CASE-006: Run key HKCU Software Microsoft Windows CurrentVersion Run named socks5_powershell, value powershell.exe -windowstyle hidden -ExecutionPolicy Bypass. Also a VBS file in the Startup folder executed by cscript. Verdict: escalate.

## Mistake to avoid

Do not delete the persistence yourself. That destroys evidence. Document it and escalate.
