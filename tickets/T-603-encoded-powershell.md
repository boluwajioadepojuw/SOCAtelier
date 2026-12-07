# T-603 — PowerShell con comando codificato

| Campo | Valore |
| --- | --- |
| Ticket | T-603 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 10:05 (Europe/Rome) |
| Stato | Chiuso |
| Priorità | P2 |
| Categoria | Esecuzione sospetta / PowerShell |
| Asset / utente | WIN-SOC-01 (10.77.20.10) / admin.lab |
| Sorgente | Elastic Security — regola Sigma lynx-encoded-powershell |
| Tecnica | T1059.001, T1027 |

## Alert

powershell.exe eseguito con -EncodedCommand su WIN-SOC-01.

## Evidenza

Query Elastic:

    event.dataset: "windows.sysmon_operational" and event.code: "1"
    and process.executable: "*\\powershell.exe"
    and process.command_line: "*-EncodedCommand*"

Comando codificato decodificato (Base64 -> UTF-16LE): uno script di deployment che
configura una share e un servizio. Processo padre: cmd.exe lanciato da un job di
amministrazione pianificato. Utente: admin.lab.

## Triage

1. Decodificato il comando e annotato il contenuto nel ticket.
2. Verificato il processo padre: job di amministrazione, presente nel calendario delle
   attivita' del laboratorio.
3. Verificata la finestra temporale: coincide con la manutenzione programmata.
4. Cercato lo stesso comando su altri host: presente solo su WIN-SOC-01.
5. Nessuna connessione esterna sospetta dal processo.

## Decisione

**CHIUSO — attivita' amministrativa documentata.** Vedi
[closeouts/CLOSE-603](closeouts/CLOSE-603-powershell-benign.md).
Proposta: aggiungere un filtro per il job di amministrazione, per ridurre i falsi positivi.

## Nota per il passaggio di consegne

- Nessuna azione pendente.
- Filtro da proporre al detection team (ticket di tuning).
