# Ticketing flow: SOC, NOC and this project

Three words first:

| Word | What it is |
|---|---|
| Alert | a detection from SIEM, EDR or NDR |
| Case | the investigation record that groups related alerts |
| Ticket | the work item in the ITSM system, with priority, SLA, notes and assignment |

A case is not a ticket. The ticket is the service record; the case is the technical record.

## Real SOC ticketing

~~~mermaid
flowchart TD
    A[SIEM / XDR alert] --> B[Tier 1 triage in the SIEM console]
    B --> C{Real or false positive?}
    C -->|False positive| D[Document and close the alert]
    C -->|Needs work| E[Create ticket in ITSM]
    C -->|Auto-created by SOAR| E
    E --> F[L1 works the ticket: scope, notes, evidence, priority]
    F --> G{Decision}
    G -->|Close| H[Closure reason and ticket closed]
    G -->|Escalate| I[Ticket assigned to Tier 2 with handoff]
    I --> J[Tier 2 investigates and resolves]
    H --> K[Shift handover and case closeout]
    J --> K
    K --> L[Knowledge base or rule tuning if needed]
~~~

Notes:

- The ticket is the source of truth for the service: priority, SLA, owner, history.
- Many SOCs auto-create tickets from alerts through SOAR. Others create them only after triage to avoid flooding ITSM.
- The SIEM keeps the evidence; the ticket keeps the work and communication record.

## Real NOC ticketing

~~~mermaid
flowchart TD
    A[Monitoring alarm: network, server, service] --> B[NOC incident ticket in ITSM]
    B --> C[NOC diagnosis: ping, port, interface, latency, service status]
    C --> D{Fixable at NOC?}
    D -->|Yes| E[Fix and document resolution]
    D -->|No| F[Escalate to carrier, vendor or L2]
    F --> G[Track external case on the same ticket]
    G --> E
    E --> H[Close with resolution]
    H --> I[Change or RCA if needed]
~~~

Notes:

- NOC tickets are usually availability and performance incidents, not threat alerts.
- NOC often works with carriers and vendors.
- NOC also has change and IMAC work, which are separate ticket types.
- SOC and NOC often share the same ITSM but use different queues, categories and SLAs.

## This project: SOC ticketing

~~~mermaid
flowchart TD
    A[Lynx detection pipeline] --> B[Case created in Lynx]
    B --> C[Analyst opens the case]
    C --> D[Priority proposal from severity x asset criticality]
    D --> E{Analyst accepts or changes}
    E -->|Accept| F[CONFIRMED priority]
    E -->|Change with reason| G[CHANGED priority]
    F --> H[Create ticket in osTicket]
    G --> H
    H --> I[osTicket ticket: SOC department, priority, SLA help topic]
    I --> J[Ticket number stored on the case]
    J --> K[Ticket-first gate: assign / note / escalate / close unlock]
    K --> L[L1 works: assignee, notes, evidence]
    L --> M{Decision}
    M -->|False positive, benign, duplicate| N[Case closed with outcome and reason]
    M -->|Suspicious| O[Escalation pack: summary, findings, ruled out, evidence]
    O --> P[Tier 2 ticket and case follow-up]
    N --> Q[Case closeout document]
    P --> Q
    Q --> R[Shift handover and daily report]
~~~

## This project: NOC side

~~~mermaid
flowchart LR
    A[Availability check in Lynx] --> B[NOC queue in osTicket]
    B --> C[NOC ticket, e.g. shared drive outage]
    C --> D[Diagnose and document]
    D --> E[Close or escalate]
~~~

The NOC side is partial: there is a NOC department, a NOC queue, availability checks and one sample ticket. There is no full network monitoring integration or carrier escalation.

## What is real and what is not in this project

| Real SOC/NOC | This project |
|---|---|
| Alert or SOAR creates the ticket | Analyst creates the ticket manually, by design (ticket-first) |
| Ticket and SIEM case stay in sync | Ticket number stored on case; status is not two-way synced |
| Client communication through ticket or email | Ticket thread and notes exist; no email ingestion |
| NOC has monitoring integrations and vendor cases | NOC is a queue, availability checks and one sample ticket |
| Closure written in the ticket | Closure reason in Lynx and closeout; ticket updated manually |
| Assignment rules | Analyst assigns manually |

## Why the project chose manual ticket-first

Earlier the bridge created tickets automatically. That was removed on purpose:

- the analyst owns the decision;
- every case has a human who opened the ticket;
- no bulk export and no silent auto-ticket;
- the ticket can still be created in one click, and the priority/SLA mapping is automatic.

## How to explain it in the interview (Italian)

> "Nel SOC l'alert arriva dal SIEM o dall'XDR. Il caso tecnico resta nel SIEM; il ticket va nell'ITSM e contiene priorità, SLA, note, presa in carico, escalation e chiusura. Nel mio progetto il caso nasce in Lynx, l'analista conferma la priorità e apre il ticket in osTicket: da quel momento il ticket è il record del lavoro. Nel NOC il flusso è simile, ma gli allarmi sono di disponibilità e performance, e spesso si escalano a carrier o fornitori. Nel laboratorio il lato NOC è solo parziale: coda NOC, controlli di disponibilità e un ticket di esempio."
