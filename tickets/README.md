# SOC L1 Ticket Pack — 8 ticket di triage

Otto ticket compilati come li compilerebbe un analista L1 durante il turno, su scenari
controllati del laboratorio SOCAtelier. Ogni ticket contiene: alert, evidenza, priorità e
SLA, note di triage, decisione e nota per il passaggio di consegne.

## Cosa c'è dentro

| Cartella / file | Contenuto |
| --- | --- |
| T-601 .. T-608 | 8 ticket di triage |
| [closeouts/](closeouts/) | 3 chiusure formalizzate (falso positivo / benigno / contenimento deciso) |
| [escalations/](escalations/) | 1 pacchetto di escalation completo per L2 |
| [reports/](reports/) | 1 passaggio di consegne compilato + 1 report giornaliero |
| [KPI-DEFINITIONS.md](KPI-DEFINITIONS.md) | Definizioni dei KPI usati nel report giornaliero |

## Indice dei ticket

| Ticket | Scenario | ATT&CK | Priorità | Decisione |
| --- | --- | --- | --- | --- |
| [T-601](T-601-phishing-email.md) | Email di phishing segnalata dall'utente | T1566.001 | P3 | Chiuso — benigno |
| [T-602](T-602-failed-logon-spray.md) | Raffica di login falliti (4625) | T1110 | P2 | Chiuso — nessun accesso; contenimento deciso |
| [T-603](T-603-encoded-powershell.md) | PowerShell con comando codificato | T1059.001, T1027 | P2 | Chiuso — benigno documentato |
| [T-604](T-604-new-local-admin.md) | Nuovo account locale amministratore | T1136.001 | P1 | Escalato a L2 |
| [T-605](T-605-scheduled-task.md) | Scheduled task creata da shell | T1053.005 | P3 | In osservazione |
| [T-606](T-606-executable-in-temp.md) | Eseguibile scritto in cartella temp | T1105 | P3 | In osservazione |
| [T-607](T-607-outbound-suspicious-ip.md) | Connessione in uscita verso IP sospetto | T1071 | P2 | Escalato a L2 |
| [T-608](T-608-usb-file-copy.md) | Copia file su supporto rimovibile (policy) | T1052 | P4 | Chiuso — evidenza insufficiente |

## Prove visive (istanza osTicket del laboratorio)

Screenshot presi dall'istanza osTicket in esecuzione (http://localhost:8080), non ricostruiti.
Sono ticket reali del laboratorio, generati dalla bridge Lynx e dagli utenti di test.

![Coda ticket](screenshots/osticket-queue.png)
*Coda "Open": 14 ticket con priorità, assegnatario, SLA e flag di scadenza.*

![Ticket phishing](screenshots/osticket-phishing.png)
*#510384 — phishing segnalato: priorità High, SLA P2 (4 ore), thread con richiesta e dettagli dell'email.*

![Ticket credential access](screenshots/osticket-credential-access.png)
*#683296 — possible credential access (CASE-012): priorità Emergency, ticket in carico a SOC Tier 1.*

![Ticket servizio NOC](screenshots/osticket-shared-drive.png)
*#510386 — shared drive non raggiungibile: il lato NOC/service desk dello stesso ambiente.*

## Provenance

- T-601 to T-608 are **scenario tickets** written from controlled lab runs. The
  T- IDs are not osTicket numbers.
- The four screenshots are from the real osTicket instance used in the lab.
- There is no production containment in this lab. IP blocks and isolation are
  documented decisions or proposed actions, not executed firewall/EDR changes.
- No real client data is used. The scenarios are labelled as controlled.
- The ticketing logic in the console is real: ticket-first gate, priority
  confirmation, assigned notes, escalation pack and closure reason.

## Regole del gioco

- Ogni decisione è motivata: "chiuso" senza motivo non è una decisione.
- Le query eseguite sono nel ticket: chi riprende il caso non deve indovinare.
- I casi che non posso chiudere diventano escalation o "in osservazione" con una prossima azione.
- I gap di visibilità si annotano e si propongono al detection team (non si inventano dati).
