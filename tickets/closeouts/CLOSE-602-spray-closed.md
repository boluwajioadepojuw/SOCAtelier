# Chiusura — ticket #602 (raffica di login falliti)

**Decisione:** chiuso — attacco brute force contenuto, nessun accesso riuscito.

## Motivo

- 28 eventi 4625 su web01 dall'IP 10.77.20.99 in 42 secondi.
- Nessun evento 4624 (login riuscito) dallo stesso IP.
- Nessuna evidenza di movimento verso altri host.
- Blocco IP applicato sul gateway e registrato.

## Azioni fatte

1. Blocco IP sul gateway (durata 7 giorni).
2. Verifica dell'account root: nessuna modifica alle credenziali.
3. Controllo degli altri host: nessun tentativo.
4. Ticket aggiornato con query ed evidenze.

## Cosa resta

- Monitorare la ricomparsa dell'IP o tentativi da IP vicini.
- Se l'IP riappare, valutare escalation a L2 per analisi della sorgente.

## Lezione appresa

- La query "login riusciti dallo stesso IP" e' il controllo che decide tutto: va nel KB.
