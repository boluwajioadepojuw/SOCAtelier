# Worked case — CASE-006, worked end to end (example)

> What this is: a complete, human-run case record written from the shipped
> CASE-006 dataset (52 behaviour records, real values). It shows the L1 loop the
> project never demonstrated: take -> investigate -> decide -> escalate -> ticket
> -> hand over. CASE-006 is an **archived replay** from 10/06/2026, not a live run.

| Field | Value |
| --- | --- |
| Case | CASE-006 |
| Host | WIN-SOC-01 (asset criticality: high) |
| Window | 17:09-17:16 UTC, 10/06/2026 |
| Behaviours | 52 across 6 profiles |
| Highest severity | HIGH |
| Risk (detector) | 6,585 |
| Analyst | Boluwaji Oluwaseyi Adepoju |

## 0. What the queue showed

CASE-006, 52 behaviours, tactics EXECUTION / PERSISTENCE / DISCOVERY.
Top profiles: cmd_shell_execution (25), whoami_execution (8),
powershell_download_cradle (4), wscript_execution (4), net_user_created (4).

## 1. Take the case (human action)

```bash
curl -X POST http://localhost:8000/api/cases/CASE-006/assign \
  -H 'Content-Type: application/json' -d '{"assignee":"analyst"}'
```

State after: OPEN, assignee=analyst. Nobody else works it.

## 2. Triage note 1 — what actually fired (real records)

```
17:09:10  powershell_download_cradle  T1059.001  HIGH
          powershell.exe & {Invoke-WebRequest -Uri 127.0.0.1 -Method POST -Body ...T1027-cc-macro.xlsm}
17:09:17  cmd_shell_execution         T1059.003  LOW
          cmd.exe /c ...\temp_T1027js.zip\T1027js.js
17:09:19  whoami_execution            T1033      LOW
17:09:57  wscript_execution           T1059.005  MEDIUM
          cscript.exe ...\Startup\vbsstartup.vbs
17:10:01  powershell_bypass_policy    T1059.001  MEDIUM
          Set-ItemProperty HKCU:\...\Run "socks5_powershell" = powershell -w hidden -ExecutionPolicy Bypass
17:10:10  reg_query                   T1012      LOW
```

```bash
curl -X POST http://localhost:8000/api/cases/CASE-006/notes \
  -H 'Content-Type: application/json' \
  -d '{"note":"3 fasi: download cradle PowerShell (17:09:10), script VBS in Startup eseguito da cscript con Run key socks5_powershell (17:09:57-17:10:01), poi enumerazione. Verificato: la Run key punta a powershell -w hidden -ExecutionPolicy Bypass."}'
```

## 3. Triage note 2 — what I checked and ruled out

Checked: parent chain (all children of the same interactive session), Startup
folder write, Run key value, external connections in the window.
Ruled out: **legitimate software deployment** — the commands reference Atomic
Red Team payload paths and the Run key value is a hidden PowerShell launcher;
no installer, no signed vendor process, no change ticket.

```bash
curl -X POST http://localhost:8000/api/cases/CASE-006/notes \
  -H 'Content-Type: application/json' \
  -d '{"note":"Escluso deploy software legittimo: nessun installer/vendor process, nessun change ticket; i comandi citano payload Atomic Red Team e la Run key lancia PowerShell hidden con policy bypass. Attivita malevola confermata."}'
```

## 4. Decision — escalate, not close

Escalation criteria met: persistence established, execution of a downloaded
script, credential-adjacent host (criticality high), L1 cannot scope the full
chain (raw Sysmon events for this archived case are not available).

## 5. Escalate with the handoff pack (human action)

```bash
curl -X POST http://localhost:8000/api/cases/CASE-006/escalate \
  -H 'Content-Type: application/json' -d '{
    "summary": "Persistence via HKCU Run key (socks5_powershell) plus Startup VBS execution by cscript, after a PowerShell download cradle. Archived replay, raw Sysmon unavailable, full chain not scopeable at L1.",
    "findings": [
      "17:09:10 powershell download cradle (Invoke-WebRequest)",
      "17:09:57 cscript executes vbsstartup.vbs from Start Menu Startup",
      "17:10:01 Run key socks5_powershell -> powershell -w hidden -ExecutionPolicy Bypass"
    ],
    "ruled_out": [
      "Software deployment: no installer, no signed vendor process, no change ticket",
      "Administrative script: command line references Atomic Red Team payload paths"
    ],
    "evidence": ["CASE-006", "IR-006", "behaviors-CASE-006-2026-06-10.json"]
  }'
```

Result: status ESCALATED, escalation_pack stored on the case.

## 6. Open the ticket — by hand

```bash
curl -X POST http://localhost:8000/api/cases/CASE-006/ticket
```

The bridge has **no automatic export path anymore**: a ticket exists only because
a human asked for it for this case. Idempotent: asking twice returns the same id.

## 7. Shift handover note (10 lines)

```
SHIFT HANDOVER - WIN-SOC-01 - CASE-006
State: ESCALATED to L2 at 22:41, ticket #example
What happened: persistence (Run key socks5_powershell) + Startup VBS after a PS download cradle
What I verified: Run key value, Startup file, parent chain, no change ticket
What I ruled out: legitimate deployment, admin script
Open questions: full process chain (archived case, no raw Sysmon), origin of the payload
Watch next shift: any whoami/reg query on WIN-SOC-01 from the same interactive session
Owner: analyst
```

## 8. What this proves (interview value)

- You can take a case and own it, with notes someone else can follow.
- You can separate signal from noise inside 52 behaviours (6 profiles, 3 phases).
- You can decide escalate vs close using written criteria.
- You can hand tier 2 a pack, not a paragraph.
- You can say who opened the ticket and why: the analyst, not the tool.

## Screenshots to capture on the live console

1. Case assigned to you (owner visible in the workflow panel).
2. Two triage notes on the case.
3. Escalation pack shown as ESCALATED.
4. The ticket number on the case.
