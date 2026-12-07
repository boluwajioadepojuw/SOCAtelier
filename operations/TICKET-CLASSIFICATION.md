# Classificazione ticket e priorità (SOC/NOC L1)

## Priorità: impatto x urgenza

| | Urgenza alta | Urgenza media | Urgenza bassa |
| --- | --- | --- | --- |
| **Impatto alto** (servizio critico, più utenti, dati sensibili) | P1 | P2 | P3 |
| **Impatto medio** (singolo host, utente non privilegiato) | P2 | P3 | P4 |
| **Impatto basso** (utente singolo, attività sospetta isolata) | P3 | P4 | P4 |

## Tempi indicativi (laboratorio, da adattare a SLA reali)

| Priorità | Presa in carico | Prima analisi | Aggiornamento | Escalation se non risolto |
| --- | --- | --- | --- | --- |
| P1 | 5 min | 15 min | ogni 30 min | immediata a L2 |
| P2 | 15 min | 30 min | ogni 60 min | entro 2 h |
| P3 | 60 min | 4 h | ogni turno | entro 1 giorno |
| P4 | 1 giorno | 2 giorni | ogni 2 giorni | non prevista |

## Categorie (una sola primaria per ticket)

- **Phishing / social engineering** — email sospetta, allegato, link, credenziali.
- **Malware / endpoint** — esecuzione sospetta, file creato, processo inatteso.
- **Brute force / accesso** — tentativi falliti, account lockout, login anomalo.
- **Movimento laterale** — SMB, RDP, share access, autenticazioni verso altri host.
- **Persistenza** — scheduled task, run key, servizi, account creati.
- **Esfiltrazione / C2** — connessioni anomale, DNS sospetto, traffico in uscita.
- **Disponibilità (NOC)** — servizio/apparato non raggiungibile, latenza, errori.
- **Falso positivo / tuning** — regola da correggere, filtro da proporre.
- **Richiesta di servizio (Service Desk)** — accesso, informazione, cambio configurazione.

## Campi obbligatori del ticket

1. Titolo: host - comportamento - tecnica ATT&CK se nota.
2. Categoria e priorità (provvisoria -> definitiva).
3. Asset e utente coinvolti, criticità.
4. Timestamp primo/ultimo evento, fuso orario dichiarato.
5. Evidenza: query, risultati, allegati.
6. Azioni eseguite e loro esito.
7. Escalation: destinatario, ora, motivo.
8. Passaggio di consegne: cosa manca e prossima azione.

## Esempi

| Caso | Categoria | Priorità | Motivo |
| --- | --- | --- | --- |
| Brute force SSH su web01 con blocco IP (IR-007) | Brute force | P3 -> P2 se login riusciti | Impatto medio, urgenza media |
| PowerShell codificato con connessione esterna (IR-003) | Malware / C2 | P2 | Esecuzione sospetta, possibile C2 |
| LSASS access da processo non noto (IR-004) | Credential access | P1 | Compromissione potenziale credenziali |
| Sorgente log mancante su agente | Visibilità | P2 | Riduzione visibilità SOC |
| Utente chiede accesso a una cartella | Richiesta di servizio | P4 | Basso impatto, bassa urgenza |

## Riferimenti ITIL e ISO 27001

- **Incident vs problem:** il ticket descrive l'incidente; se lo stesso problema si ripete
  piu volte, si apre una voce di problem management.
- **SLA:** i tempi sopra sono obiettivi interni del laboratorio, non contratti reali.
- **ISO/IEC 27001 (gestione incidenti):** ogni incidente ha un responsabile, una timeline,
  una classificazione e una fase di apprendimento (aggiornamento KB/SOP).
