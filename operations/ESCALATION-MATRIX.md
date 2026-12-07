# Matrice di escalation L1 -> L2

**Scopo:** decidere in modo uniforme quando un caso deve passare al secondo livello
e con quali informazioni, evitando sia l'escalation inutile sia la gestione fuori mandato.

## Quando si escala

| Condizione | Esempio dal laboratorio | Destinatario | Tempo massimo |
| --- | --- | --- | --- |
| Compromissione confermata o fortemente sospetta | Credential dumping su LSASS, esecuzione PowerShell codificata con connessione esterna | L2 SOC / Incident Response | 15 min |
| Account privilegiato coinvolto | Login sospetto su account amministrativo, creazione utente da shell | L2 SOC | 15 min |
| Servizio critico non disponibile | Portale web interno irraggiungibile | NOC / referente servizio | 15 min |
| Movimento laterale o più host coinvolti | Stesso IP attaccante su due host, share access anomalo | L2 SOC | 30 min |
| Visibilità insufficiente | Log mancanti, agente offline, sorgente non coperta | L2 SOC / Detection Engineering | 30 min |
| Richiesta che supera il mandato L1 | Isolamento server critico, modifica regole, cancellazione dati | Referente di turno, poi L2 | 15 min |

## Quando NON si escala (e cosa fare)

- **Falso positivo noto:** chiudere con motivazione, proporre il tuning, aggiornare la KB.
- **Attività autorizzata** (es. scansione pianificata): chiudere citando l'autorizzazione.
- **Alert duplicato:** unire al ticket esistente invece di escalare due volte.

## Pacchetto di escalation (obbligatorio)

Prima di passare il ticket a L2 deve contenere:

1. **Ticket ID** e priorità aggiornata.
2. **Timeline** con timestamp e fuso orario (UTC o Europe/Rome, dichiarato).
3. **Host/utente/asset** con criticità.
4. **Evidenza**: query eseguite, risultati, screenshot o estratto log.
5. **Azioni già fatte** (contenimento, blocchi) e loro esito.
6. **Ipotesi** dell'analista e **cosa serve** da L2.
7. **Prossima azione prevista** se L2 non risponde entro il tempo concordato.

## Comunicazione

- Escalation scritta nel ticket + notifica al referente di turno.
- Mai escalation solo a voce: se è a voce, si annota subito nel ticket.
- Aggiornare il ticket anche quando L2 prende in carico (stato e ora).

## Riferimenti

- Priorità e SLA: [TICKET-CLASSIFICATION.md](TICKET-CLASSIFICATION.md)
- Passaggio di consegne: [SHIFT-HANDOVER-TEMPLATE.md](SHIFT-HANDOVER-TEMPLATE.md)
- Procedura di triage: [SOP-TRIAGE.md](SOP-TRIAGE.md)
