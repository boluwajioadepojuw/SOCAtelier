# T-602 — Raffica di login falliti (4625)

| Campo | Valore |
| --- | --- |
| Ticket | #602 |
| Data / ora | 28/11/2026 03:41 (Europe/Rome) |
| Stato | Chiuso (contenuto) |
| Priorità | P2 |
| Categoria | Brute force / accesso |
| Asset / utente | web01 (10.77.30.10) / account root |
| Sorgente | Saved search SplunkHarbor "brute force" + Elastic Security |
| Tecnica | T1110 |

## Alert

28 logon falliti (4625) su web01 dall'IP 10.77.20.99 in 42 secondi.

## Evidenza

Query Splunk:

    index=* EventCode=4625
    | stats count min(_time) as primo max(_time) as ultimo by src_ip, user
    | where count > 10

Risultato: 28 eventi, window 03:40:12-03:40:54, src_ip 10.77.20.99, user root.

Verifica login riusciti:

    index=* EventCode=4624 src_ip=10.77.20.99

Risultato: nessun evento.

## Triage

1. Validato l'alert sul dato grezzo: eventi 4625 reali su web01.
2. Cercato login riusciti dallo stesso IP: nessuno.
3. Verificato l'account: root, servizio non esposto su Internet, solo rete interna.
4. Controllato lo stesso IP sugli altri host: nessun altro tentativo.
5. Applicato blocco IP sul gateway (regola locale), registrato nel ticket.

## Decisione

**CHIUSO — tentativo di brute force contenuto, nessun accesso riuscito.**
Vedi [closeouts/CLOSE-602](closeouts/CLOSE-602-spray-closed.md).

## Nota per il passaggio di consegne

- Blocco IP attivo fino a 05/12/2026 03:55; verificare eventuale ricomparsa.
- Il caso corrisponde a IR-007 (workflow osTicket) del laboratorio.
