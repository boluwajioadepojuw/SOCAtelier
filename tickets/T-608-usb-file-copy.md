# T-608 — Copia file su supporto rimovibile (policy)

| Campo | Valore |
| --- | --- |
| Ticket | T-608 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 16:10 (Europe/Rome) |
| Stato | Chiuso — evidenza insufficiente |
| Priorità | P4 |
| Categoria | Regola di policy / esfiltrazione su supporto rimosso |
| Asset / utente | WIN-SOC-01 / utente demo |
| Sorgente | Richiesta di verifica (nessun log sorgente dedicato) |
| Tecnica | T1052 (ipotetica) |

## Alert

Segnalazione di potenziale copia di file su chiavetta USB. Il laboratorio non ha una
sorgente log per i dispositivi rimovibili (nessun evento USB centralizzato).

## Cosa ho potuto verificare

- Eventi file su WIN-SOC-01 nella finestra indicata: presenti, ma senza indicazione del
  dispositivo di destinazione.
- Nessun log di "removable media" in Elastic o SplunkHarbor: la sorgente non esiste.
- La console non espone una vista dispositivi.

## Decisione

**CHIUSO — evidenza insufficiente (gap di visibilità).** Non invento una conclusione: senza
log dei dispositivi non posso dire ne' che la copia sia avvenuta ne' che sia benigna.
Gap annotato e proposto al detection team: aggiungere telemetria per i supporti rimovibili
e una regola dedicata.

## Nota per il passaggio di consegne

- Gap di visibilita' aperto: senza sorgente log il controllo e' impossibile.
- Proposta: abilitare l'audit dei dispositivi e creare una regola Sigma; inserire la tecnica
  nel backlog di SigScope.
