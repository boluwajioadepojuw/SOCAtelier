# Playbook 04 — Credential access (LSASS, SAM, shadow, password files)

**Why L1 cares:** stolen credentials let the attacker move and hide as a normal user. This is the most serious L1 alert type.
**ATT&CK:** T1003.001 (LSASS), T1003.002 (SAM), T1003.008 (etc/shadow), T1552 (unsecured credentials).

## What you see

- A process opens lsass.exe (Windows, EID 10).
- procdump, mimikatz, comsvcs.dll, Task Manager dumping memory.
- reg save of SAM, SYSTEM, SECURITY.
- Linux: cat /etc/shadow, grep for password, copy of .ssh keys.

## Step-by-step L1 checks

1. **Which process did the access?** Path, name, signature. A normal EDR or AV product is allowed.
2. **Which user?** An admin doing maintenance is different from a standard user.
3. **What arguments?** Dump path, output file, target process name.
4. **Was a file created?** Look for .dmp, .hive, .zip, .txt in Temp or Public.
5. **What happened after?** New logins, new sessions, lateral movement, new accounts.
6. **Linux:** who ran it, was it root, was the file copied or archived, was it uploaded?
7. **Do not touch the machine.** This is evidence.
8. **Write the note and escalate fast:** host, user, process, target, files, time.

**In this lab:** Windows profiles for LSASS access (EID 10), SAM, mimikatz; Linux profiles for shadow and SSH keys.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| Unknown process opens lsass.exe | EDR or AV product reading lsass | Dump attempt blocked by protection |
| procdump or mimikatz in a command line | IT admin using Task Manager with approval | Authorised forensic collection |
| reg save SAM + SYSTEM in a row | Backup tool with a documented task | Security test |

## Decision

- **Close as false positive:** known security product and documented reason. Write the product name and why.
- **Escalate immediately:** unknown process, or dump file created, or several credential stores touched. Within 15 minutes.
- **Incident:** credentials used after the dump, or several hosts affected.

## Handoff pack for tier 2

1. Summary: what accessed credentials, on which host, as which user.
2. Findings: process, arguments, file created, target process, time.
3. Ruled out: AV, EDR, backup, documented admin action.
4. Evidence: EID 10 or EID 1 event, file path, hash.
5. Recommendation: isolate host, reset the user, check other hosts for the same tool.

## Real example in this repo

The detection profile lsass_process_access (EID 10, CRITICAL) and the Sigma rule for LSASS access. In the archived datasets, T1003.001 executed but produced no behaviour records (documented gap), so this is a known coverage hole in the replay data.

## Mistake to avoid

Never run a dump or open the dump file to check it. Check the event and the file name only.
