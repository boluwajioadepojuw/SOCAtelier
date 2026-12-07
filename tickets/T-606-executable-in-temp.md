# T-606 — Eseguibile scritto in cartella temp

| Campo | Valore |
| --- | --- |
| Ticket | T-606 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 14:37 (Europe/Rome) |
| Stato | In osservazione |
| Priorità | P3 |
| Categoria | Download / dropper potenziale |
| Asset / utente | WIN-SOC-01 / utente demo |
| Sorgente | Elastic Security — regola Sigma lynx-exe-dropped-temp |
| Tecnica | T1105 |

## Alert

File eseguibile scritto in %TEMP% e poi eseguito.

## Evidenza

    event.dataset: "windows.sysmon_operational" and event.code: "11"
    and file.path: "*\\AppData\\Local\\Temp\\*" and file.path: "*.exe"

- File: C:\Users\demo\AppData\Local\Temp\chrome_update.exe
- Processo che lo ha scritto: il browser (aggiornamento automatico).
- Immediatamente dopo: esecuzione del file da parte dello stesso utente.

## Triage

1. Verificato il processo che ha creato il file: aggiornamento del browser.
2. Verificato il percorso: temp utente, coerente con un updater.
3. Verificato il nome e il comportamento: coerente con l'aggiornamento atteso.
4. Controllate connessioni di rete del processo: verso domini del produttore.
5. Non ho evidenza di codice firmato nel laboratorio: rimane un livello di incertezza.

## Decisione

**IN OSSERVAZIONE** — probabilmente benigno, ma il laboratorio non permette di verificare
la firma del file. Proposta di tuning: aggiungere un filtro per updater noti, come gia' fa
la regola per MsiExec/setup/install.

## Nota per il passaggio di consegne

- Ricontrollare il nome del file e il dominio contattato nel prossimo turno.
- Se compare un eseguibile con nome diverso o un dominio non noto, escalare.
