# Playbook 06 — Suspicious file dropped or executed

**Why L1 cares:** a dropped file often means the attacker is staging the next step. One file can be normal; the same file executed is not.
**ATT&CK:** T1105 (tool transfer), T1204.002 (user executes file), T1059 (script execution).

## What you see

- New .exe, .dll, .bat, .ps1, .js, .hta, .iso in Temp, Public, Downloads or AppData.
- A process writes a file and then starts it.
- Antivirus detects but does not delete.
- Signed binary in a strange folder.

## Step-by-step L1 checks

1. **What is the file?** Full path, name, extension, size, hash.
2. **Who wrote it?** The process that created the file. Installer or browser is normal. PowerShell or cmd is not.
3. **Was it executed?** Look for a process with the same name or path after the write.
4. **Is it signed?** Publisher name and signature status. Unsigned in Temp is bad.
5. **Children and network.** Did it start processes? Did it connect out?
6. **Before and after.** Check 30 minutes around the write. Downloads, emails, links.
7. **Is it known software?** Search the hash, check the vendor path.
8. **Write the note:** path, hash, writer, execution, network, decision.

**In this lab:** profile exe_dropped_temp (Windows EID 11), linux_binary_dropped_tmp, hunt template HT-05/HT-09.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| Unsigned exe in Public or Temp then executed | Installer dropping setup.exe in Temp (measured FP in this lab) | Malware quarantined by AV |
| PowerShell writes a script and runs it | Browser downloading a file the user asked for | File dropped by a security test |
| File in Startup plus Run key in the same minute | Software update with a signed path | Blocked by application control |

## Decision

- **Close as false positive:** signed installer, documented software, no execution of a strange file.
- **Escalate:** unsigned file in a strange path that was executed, or file + persistence, or file + network.
- **Incident:** the same file on several hosts, or it ran with admin rights.

## Handoff pack for tier 2

1. Summary: file, path, hash, who wrote it, was it executed.
2. Findings: writer process, execution time, children, network, persistence if any.
3. Ruled out: installer, browser download, update.
4. Evidence: EID 11 and EID 1 events, file path, hash, timestamps.
5. Recommendation: quarantine the file, isolate the host if executed, hunt the hash.

## Real example in this repo

Measured false positive: msiexec writing setup.exe into the user Temp folder. The rule exe_dropped_temp now excludes installers by process name. That is why the rule is quieter now.

## Mistake to avoid

Do not run the file and do not delete it before the case is decided. Hash it, list it, escalate it.
