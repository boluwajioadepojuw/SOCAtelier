# Playbook 02 — Suspicious PowerShell

**Why L1 cares:** PowerShell is a normal admin tool. Attackers use it because it is already on the machine.
**ATT&CK:** T1059.001 (PowerShell), T1027 (obfuscation), T1105 (download).

## What you see

- PowerShell with encoded command: -enc, -EncodedCommand.
- PowerShell with hidden window: -w hidden, -windowstyle hidden.
- PowerShell that downloads: DownloadString, DownloadFile, Invoke-WebRequest, iwr, WebClient.
- PowerShell with a policy bypass: -ExecutionPolicy Bypass, -ep bypass.

## Step-by-step L1 checks

1. **Read the full command line.** Not the alert text. The real line from the event.
2. **Who started it?** Look at the parent process. A user clicking an app is different from Word or a script host starting PowerShell.
3. **Decode the payload if it is encoded.** Copy the base64 part and decode it. Read what it does.
4. **Check the user and the machine.** Is this an admin? Is this machine used for admin work?
5. **Check children and network.** Did PowerShell start other processes? Did it connect out? To which IP or domain?
6. **Check files.** Did it write a file? Where? Temp, Startup, Public?
7. **Decide:** normal admin script with a known task = close. Encoded + hidden + download = escalate.
8. **Write the note:** command line, parent, decoded content, network, files, decision.

**In this lab:** use hunt template HT-02 (encoded PowerShell) and the Cross-layer tab for network context.

## Signals

| True positive | False positive | Benign positive |
| --- | --- | --- |
| -enc or -w hidden + download + child process | Software installer using PowerShell with a signed vendor path | Encoded command from a known management tool |
| PowerShell started by Word, Excel, mshta, wscript | Admin script from a documented task | Attack blocked by policy or AV before execution |
| Payload decodes to download or credential access | Monitoring agent with a fixed command | Test from the security team |

## Decision

- **Close as false positive:** signed vendor tool, documented task, no network, no children.
- **Escalate:** encoded or hidden + network + unusual parent. Escalate within 30 minutes.
- **Incident:** payload runs on several hosts, or credentials are involved.

## Handoff pack for tier 2

1. Summary: what ran, where, from which parent.
2. Findings: command line, decoded payload, children, network destinations, files written.
3. Ruled out: installer, admin script, monitoring tool.
4. Evidence: timestamps, host, user, process IDs, relevant screenshots.
5. Recommendation: isolate the host, reset the user, block the destination.

## Real example in this repo

CASE-006 (17:09:10): PowerShell download cradle with Invoke-WebRequest, then cscript from the Startup folder, then a Run key named socks5_powershell with -w hidden -ExecutionPolicy Bypass. Verdict: escalate.

## Mistake to avoid

Do not decode a payload by running it. Decode the text only.
