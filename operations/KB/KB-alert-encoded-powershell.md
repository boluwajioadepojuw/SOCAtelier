# KB — PowerShell con comando codificato

**Alert:** esecuzione di PowerShell con parametro codificato (-EncodedCommand / -enc).
**Regola Sigma:** `sigma-rules/lynx-encoded-powershell.yml` (T1059.001, T1027).
**Sorgente:** Sysmon EID 1 (process creation) via Elastic; stesso evento visibile in SplunkHarbor.

## Cosa significa

L'argomento codificato nasconde il contenuto dello script in Base64: e' un modo comune per
evitare l'ispezione in chiaro. Non e' automaticamente malevolo, ma e' un segnale forte quando
compare su un endpoint che non esegue automazioni.

## Query di triage

Splunk (Sysmon TA):

    sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
      Image="*\\powershell.exe" (CommandLine="*-EncodedCommand*" OR CommandLine="*-enc *")

Elastic KQL:

    event.dataset: "windows.sysmon_operational" and event.code: "1"
      and process.executable: "*\\powershell.exe"
      and (process.command_line: "*-EncodedCommand*" or process.command_line: "*-enc *")

## Passi

1. Decodificare il comando: copiare la stringa Base64 e decodificarla (CyberChef "From Base64",
   UTF-16LE per PowerShell). Annotare il contenuto nel ticket.
2. Controllare il processo padre: un genitore Office, un servizio o `cmd.exe` da script
   aumenta la sospettosita'.
3. Controllare le connessioni di rete del processo (Sysmon EID 3 / IDS): download o C2?
4. Verificare l'utente e l'host: endpoint utente, server, macchina di automazione?
5. Cercare lo stesso comando o lo stesso hash su altri host.

## Falsi positivi comuni

- Script di amministrazione o di deployment che usano comandi codificati (documentati).
- Software di gestione che lancia PowerShell con stringhe codificate.
- Lab: comandi di Atomic Red Team durante test autorizzati (verificare il calendario dei test).

## Quando escalare

Escalare a L2 se: il contenuto decodificato e' offensivo (download, esecuzione di payload,
disabilitazione di protezioni), se c'e' una connessione esterna sospetta, o se l'utente non
e' in grado di giustificare l'esecuzione.

## Ticket (esempio di titolo)

    WIN-SOC-01 - PowerShell codificato eseguito da utente X - T1059.001 - P2
