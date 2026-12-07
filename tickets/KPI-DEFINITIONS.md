# KPI del SOC L1 — definizioni

Un KPI senza definizione non e' misurabile. Questi sono quelli usati nel report giornaliero
del laboratorio; i valori sono di esempio su 8 ticket.

| KPI | Definizione | Formula | Valore esempio (28/11) |
| --- | --- | --- | --- |
| **MTTA** (mean time to acknowledge) | Tempo medio tra creazione alert e presa in carico | somma tempi / ticket | 6 minuti |
| **MTTR** (mean time to resolve) | Tempo medio tra presa in carico e chiusura ticket | somma tempi / ticket chiusi | 2 h 10 min |
| **SLA compliance** | Percentuale di ticket presi in carico entro il target di priorità | ticket in SLA / ticket totali | 100% (8/8) |
| **False positive rate** | Percentuale di alert chiusi come falsi positivi o benigni | FP / ticket chiusi | 25% (2/8) |
| **Escalation rate** | Percentuale di ticket escalati a L2 | escalati / ticket totali | 25% (2/8) |
| **Reopen rate** | Ticket riaperti dopo la chiusura | riaperti / chiusi | 0% |
| **Gap di visibilita'** | Casi chiusi per assenza di log/sorgente | gap / ticket totali | 12,5% (1/8) |
| **Coverage ATT&CK** | Tecniche coperte da almeno una regola | coperte / perimetro (SigScope) | 75% (45/60) |
| **Backlog detection** | Gap di copertura aperti e loro eta' | conteggio + eta' media | 15 gap, 1 con stub aperto |

## Come si misurano nel laboratorio

- **Timestamp alert:** campo tempo dell'evento Elastic/Suricata.
- **Timestamp presa in carico:** prima modifica del ticket in osTicket.
- **Timestamp chiusura:** stato chiuso nel ticket con motivazione.
- **Escalation:** cambio di coda/stato nel ticket + pacchetto di escalation.

## Perché contano

- MTTA misura la reattivita' del turno; MTTR la capacita' di chiudere o escalare.
- SLA compliance e' il vincolo contrattuale del servizio.
- False positive rate guida il tuning delle regole (e il backlog per il detection team).
- Gap di visibilita' e backlog sono input per chi scrive le regole: il cerchio si chiude.

## Nota

Questi valori sono di un laboratorio su scenari controllati: servono a dimostrare che il
processo e' misurato, non a rappresentare le prestazioni di un SOC reale.
