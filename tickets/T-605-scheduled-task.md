# T-605 — Scheduled task creata da shell

| Campo | Valore |
| --- | --- |
| Ticket | T-605 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 12:03 (Europe/Rome) |
| Stato | In osservazione |
| Priorità | P3 |
| Categoria | Persistenza |
| Asset / utente | WIN-SOC-01 / utente demo |
| Sorgente | Elastic Security — regola Sigma lynx-schtasks-persistence |
| Tecnica | T1053.005 |

## Alert

schtasks.exe con /create lanciato da cmd.exe su WIN-SOC-01.

## Evidenza

    event.dataset: "windows.sysmon_operational" and event.code: "1"
    and process.executable: "*\\schtasks.exe" and process.command_line: "*/create*"

- Task: "UpdaterCheck" con esecuzione oraria.
- Processo padre: cmd.exe, a sua volta figlio di setup.exe (installer).
- File eseguito dalla task: update_check.exe in ProgramData.

## Triage

1. Validato l'evento sul dato grezzo.
2. Risalito all'albero dei processi: installer -> cmd -> schtasks.
3. Verificato il nome della task su altre macchine: non presente.
4. L'installer e' firmato? Verifica non conclusiva nel laboratorio (nessun servizio di
   firma configurato).
5. La task potrebbe essere legittima (aggiornamento), ma il nome generico e la cartella
   ProgramData non consentono di chiuderla con certezza.

## Decisione

**IN OSSERVAZIONE** — non chiudo senza evidenza, non escalo senza impatto dimostrato.
Prossima azione: verificare la firma del file, confrontare l'hash con l'inventario software,
controllare se la task sopravvive alla disinstallazione.

## Nota per il passaggio di consegne

- Ricontrollare la task nel prossimo turno.
- Se l'hash non e' noto o la task ricompare dopo la rimozione, escalare a L2.
