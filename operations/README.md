# Operations — procedure e playbook del turno

Questa cartella contiene due insiemi di documenti, complementari:

1. **Metodo di triage + playbook (inglese, semplice)** — come si ragiona su un alert.
   È il materiale di studio del laboratorio: si legge una volta, poi si usano i playbook.
2. **Procedure operative (italiano)** — come si lavora durante un turno in un SOC italiano:
   tempi, escalation, passaggio di consegne, ticket, knowledge base.

## 1. Metodo e playbook (inglese)

| Documento | Contenuto |
| --- | --- |
| [TRIAGE_METHOD.md](TRIAGE_METHOD.md) | I 7 passi del triage, tabella decisionale (Close / Watch / Escalate / Incident) |
| [playbooks/](playbooks/) | Un playbook per tipo di alert: phishing, PowerShell sospetto, persistenza, credential access, login falliti, file droppato, movimento laterale, network scan |

## 2. Procedure operative (italiano)

| Documento | Quando si usa |
| --- | --- |
| [SOP-TRIAGE.md](SOP-TRIAGE.md) | Ciclo formale di gestione alert: tempi, checklist, azioni consentite/vietate |
| [ESCALATION-MATRIX.md](ESCALATION-MATRIX.md) | Quando escalare a L2, a chi, con quale pacchetto di evidenza |
| [SHIFT-HANDOVER-TEMPLATE.md](SHIFT-HANDOVER-TEMPLATE.md) | Passaggio di consegne: template + esempio compilato |
| [TICKET-CLASSIFICATION.md](TICKET-CLASSIFICATION.md) | Priorità P1-P4 (impatto x urgenza), categorie, tempi, campi obbligatori |
| [KB/](KB/) | Articoli per gli alert più frequenti: PowerShell codificato, burst di 4625 |

## Come si usano insieme

- **TRIAGE_METHOD** = come pensare (metodo).
- **SOP-TRIAGE** = come comportarsi nel turno, con tempi e responsabilita' (procedura).
- **Playbook** = cosa guardare per quel tipo di alert (conoscenza specifica).
- **Escalation / handover / ticket** = come si trasferisce il lavoro senza perdere contesto.
- **KB** = risposte pronte per gli alert ricorrenti.

## Principi

1. **Procedura prima dell'improvvisazione.** Se un passaggio non è scritto, si segnala e si
   propone l'aggiornamento: le procedure sono vive, non burocrazia.
2. **Evidence prima dell'azione.** Prima di contenere o chiudere, si raccolgono le prove e si
   annotano nel ticket (timestamp, host, utente, processo, rete).
3. **Un ticket, una storia.** Chi prende il turno dopo deve capire senza richiamare nessuno.
4. **Escalation senza ego.** Salire di livello è un passaggio di consegne con le informazioni giuste.

## Riferimenti

- ITIL 4: incident management, problem management, service desk, SLA.
- ISO/IEC 27001: gestione degli incidenti di sicurezza (controlli 5.24-5.28).
- Copertura delle detection: report generati da [SigScope](https://github.com/boluwajioadepojuw/SigScope).
