# KB — Burst di login falliti (4625)

**Alert:** molti eventi 4625 (logon fallito) dallo stesso IP in poco tempo.
**Rilevazione:** SplunkHarbor saved search "brute force"; in Elastic, evento Security 4625.
**Caso di riferimento:** `investigation-reports/IR-007` (ticket #512).

## Cosa significa

Un burst di login falliti puo' essere un attacco brute force, una password scaduta su un
servizio, o un errore di configurazione di un client. La domanda operativa e': **c'e' stato
un login riuscito (4624) dallo stesso IP o sullo stesso account?**

## Query di triage

Splunk:

    index=* (sourcetype="WinEventLog:Security" OR sourcetype="XmlWinEventLog:Security")
      EventCode=4625
    | stats count min(_time) as primo max(_time) as ultimo by src_ip, user
    | where count > 10

Verifica login riusciti dallo stesso IP:

    index=* EventCode=4624 src_ip=<IP_SOSPETTO>
    | table _time, user, src_ip, dest

## Passi

1. Contare i fallimenti per IP e per utente; identificare la finestra temporale.
2. Cercare login riusciti (4624) dallo stesso IP o sullo stesso account.
3. Verificare se l'account e' privilegiato o di servizio.
4. Verificare se l'IP e' interno (errore di configurazione) o esterno (attacco).
5. Se il login e' riuscito: trattare come accesso non autorizzato, escalation immediata.
6. Se nessun login riuscito: bloccare l'IP sul gateway (se previsto) e monitorare.

## Falsi positivi comuni

- Password scaduta o cambiata su un client configurato.
- Servizio o backup con credenziali errate.
- Scansione di vulnerabilita' autorizzata (verificare la finestra di test).

## Quando escalare

- Login riuscito dopo il burst (possibile compromissione) -> P1/P2, L2.
- Account privilegiato bloccato -> referente di turno + L2.
- IP interno che genera il burst -> verificare con il team di rete (possibile malware su host).

## Ticket (esempio di titolo)

    web01 - 28 login falliti da 10.77.20.99 in 42s, nessun login riuscito - T1110 - P3
