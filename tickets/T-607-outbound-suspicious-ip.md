# T-607 — Connessione in uscita verso IP sospetto

| Campo | Valore |
| --- | --- |
| Ticket | T-607 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 15:02 (Europe/Rome) |
| Stato | Escalato a L2 |
| Priorità | P2 |
| Categoria | C2 / connessione anomala |
| Asset / utente | WIN-SOC-01 / utente demo |
| Sorgente | Suricata (gateway) + Elastic Security |
| Tecnica | T1071 |

## Alert

Connessione HTTP da WIN-SOC-01 verso 185.***.***.42 (IP pubblico, nessun nome DNS)
su porta 8080. Suricata: alert categoria MALWARE sullo stesso flusso.

## Evidenza

- Flow: 10.77.20.10 -> 185.***.***.42:8080, 15/11/2026 14:58-15:01.
- Processo: chrome_update.exe (lo stesso del ticket T-606).
- DNS: nessuna risoluzione per quell'IP; connessione diretta a "raw IP".
- Threat intel del laboratorio (IocVerdict): IP non presente nelle fonti gratuite
  interrogate; dominio assente, quindi punteggio non conclusivo.
- Nessuna connessione dello stesso IP verso altri host.

## Triage

1. Correlato con T-606 (stesso processo): due eventi che insieme cambiano il quadro.
2. Verificato che il processo contatti solo quell'IP e su quella porta.
3. Interrogato l'IOC con gli strumenti di enrichment: nessun verdetto forte.
4. Verificato l'utente e la finestra temporale: nessuna attivita' pianificata.
5. Preparato handoff compatto (stesso formato di ESC-604).

## Decisione

**ESCALATO a L2** — la combinazione "eseguibile in temp + connessione a raw IP su porta non
standard" merita analisi: possibile C2. Handoff: verifica hash del file, analisi del flusso,
valutazione isolamento endpoint.

## Nota per il passaggio di consegne

- In attesa di L2; endpoint non isolato (macchina di test del laboratorio).
- Se L2 non risponde entro 60 minuti, valutare isolamento seguendo la SOP.
- Collegamento: T-606.
