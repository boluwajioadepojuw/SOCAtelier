# T-601 — Email di phishing segnalata dall'utente

| Campo | Valore |
| --- | --- |
| Ticket | T-601 (scenario, not an osTicket number) |
| Data / ora | 28/11/2026 09:12 (Europe/Rome) |
| Stato | Chiuso |
| Priorità | P3 (impatto basso, urgenza media) |
| Categoria | Phishing / social engineering |
| Asset / utente | WIN-SOC-01 / utente demo |
| Sorgente | Segnalazione utente + analisi phishing della console Lynx |
| Tecnica | T1566.001 |

## Alert

L'utente segnala una email con oggetto "Verifica il tuo account — azione richiesta" e un
pulsante "Accedi". Mittente apparentemente interno, link a un dominio diverso.

## Evidenza raccolta

- Header: From: "IT Support" <it-support@azienda-esempio.it>; Return-Path: bounce@dominio-esterno.tld
- SPF: fail; DKIM: assente; DMARC: fail sull'allineamento.
- Link: dominio registrato da pochi giorni, pagina di login simile al portale interno.
- Allegati: nessuno.
- Analisi con la console Lynx: indicatori (dominio, URL) estratti e classificati.

## Triage

1. Verificato che nessun utente abbia cliccato il link (log proxy/web: nessuna richiesta al dominio).
2. Confrontato il dominio con la lista dei domini aziendali: non appartiene all'organizzazione.
3. Ricercato il dominio nelle fonti di threat intel del laboratorio: nessun riscontro precedente.
4. Verificato il mittente interno: casella inesistente nel tenant simulato.

## Decisione

**CHIUSO — benigno per l'ambiente: tentativo di phishing riconosciuto, nessuna credenziale
inserita e nessuna richiesta al dominio.** Il dominio è stato proposto per il blocco sul
gateway; nel laboratorio il blocco non viene eseguito su un firewall di produzione. Vedi [closeouts/CLOSE-601](closeouts/CLOSE-601-phishing-benign.md).

## Prova visiva

Ticket reale nell'istanza osTicket del laboratorio: **#510384** "Phishing email reported -
possible credential harvesting", priorità High, SLA P2 (4 ore), con thread e dettagli
dell'email — [screenshot](screenshots/osticket-phishing.png).

## Nota per il passaggio di consegne

- Nessuna azione pendente.
- Proposta: aggiungere il dominio alla watchlist DomainSieve.
