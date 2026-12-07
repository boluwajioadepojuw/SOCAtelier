# T-604 — Nuovo account locale amministratore

| Campo | Valore |
| --- | --- |
| Ticket | T-604 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 11:20 (Europe/Rome) |
| Stato | Escalato a L2 |
| Priorità | P1 (impatto alto, urgenza alta) |
| Categoria | Persistenza / creazione account |
| Asset / utente | WIN-SOC-01 (10.77.20.10) / admin.lab |
| Sorgente | Elastic Security — regola Sigma lynx-account-created |
| Tecnica | T1136.001 |

## Alert

net.exe eseguito con "user /add" da una shell su WIN-SOC-01, seguito da aggiunta al gruppo
amministratori locali.

## Evidenza

Query Elastic:

    event.dataset: "windows.sysmon_operational" and event.code: "1"
    and process.executable: "*\\net.exe"
    and process.command_line: "*user*" and process.command_line: "*/add*"

Risultato: due eventi a 11:18:44 e 11:19:02, padre cmd.exe, utente admin.lab.

- Account creato: svc_backup2 (nome non presente nella lista account di servizio approvati).
- Aggiunta al gruppo Administrators confermata da evento successivo.
- Nessun ticket di change associato nella finestra temporale.
- Login successivo dell'account: nessuno.

## Triage

1. Validato l'alert sul dato grezzo (riga di comando completa).
2. Confrontato l'account con l'inventario degli account approvati: non presente.
3. Verificato il change calendar: nessuna attivita' pianificata.
4. Verificate le sessioni dell'utente admin.lab: sessione interattiva non giustificata.
5. Raccolte le evidenze e preparato il pacchetto per L2.

## Decisione

**ESCALATO a L2** — creazione di account amministratore non autorizzata, possibile
persistenza. Pacchetto: [escalations/ESC-604](escalations/ESC-604-new-local-admin.md).

## Prova visiva

Esempio reale di ticket con priorità alta e flag di scadenza nel osTicket del laboratorio:
**#683296** (CASE-012, possible credential access, priorità Emergency) —
[screenshot](screenshots/osticket-credential-access.png).

## Nota per il passaggio di consegne

- In attesa di L2; non chiudere.
- Non disabilitare l'account senza indicazione di L2: potrebbe essere utile per l'analisi.
- Monitorare login dell'account su altri host.
