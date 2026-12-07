# Passaggio di consegne tra turni

Il passaggio di consegne è un momento operativo, non una formalità: chi prende il turno
deve poter continuare senza richiamare chi esce. Si compila sempre, anche se non ci sono
casi aperti.

## Template

    TURNO:            mattina / pomeriggio / notte (07-15 / 15-23 / 23-07)
    DATA E ORA:
    OPERATORE USCENTE:
    OPERATORE ENTRANTE:

    1. STATO MONITORAGGIO
       - Dashboard, agenti e sorgenti log: tutto in ricezione? anomalie?
       - Alert aperti non ancora presi in carico:

    2. CASI APERTI
       | Ticket | Priorità | Host/Utente | Stato | Cosa manca | Prossima azione |

    3. ESCALATION PENDENTI
       | Ticket | Destinatario | Ora escalation | In attesa di | Follow-up entro |

    4. ATTIVITA' IN CORSO
       - Blocchi applicati (IP/dominio) e quando scadono
       - Isolamenti endpoint attivi
       - Modifiche o manutenzioni programmate

    5. RISCHI E NOTE
       - Cosa potrebbe esplodere nel prossimo turno
       - Richieste del cliente in attesa
       - Problemi noti di piattaforma

    6. DA FARE NEL PROSSIMO TURNO
       - [ ] ...
       - [ ] ...

## Esempio compilato (laboratorio)

    TURNO:            notte (23-07)
    DATA E ORA:       11/10/2026 23:00 - 12/10/2026 07:00
    OPERATORE USCENTE: analista L1 turno notte
    OPERATORE ENTRANTE: analista L1 turno mattina

    1. STATO MONITORAGGIO
       - Elastic e Kibana OK; SplunkHarbor OK; Suricata OK.
       - Agente Sysmon su WIN-SOC-01 attivo; nessuna sorgente mancante.
       - Alert aperti non presi in carico: nessuno.

    2. CASI APERTI
       | Ticket | Priorità | Host/Utente | Stato | Cosa manca | Prossima azione |
       | #512   | P3       | web01       | In lavorazione | conferma login riusciti | chiudere se 4624 assente |
       | #517   | P2       | WIN-SOC-01  | Escalato a L2 | analisi processo figlio | L2 entro 09:00 |

    3. ESCALATION PENDENTI
       | Ticket | Destinatario | Ora escalation | In attesa di | Follow-up entro |
       | #517   | L2 SOC       | 05:40          | analisi forense processo | 09:00 |

    4. ATTIVITA' IN CORSO
       - Blocco IP 10.77.20.99 sul gateway (applicato 06:05, scade 13/10 06:05).
       - Nessun endpoint isolato.

    5. RISCHI E NOTE
       - Il caso #517 potrebbe essere movimento laterale: monitorare stesso IP su altri host.
       - Manutenzione Elastic prevista 12/10 10:00 (fermo breve, indicato dal responsabile).

    6. DA FARE NEL PROSSIMO TURNO
       - [ ] Verificare chiusura #512 (evidenza 4624)
       - [ ] Sollecitare L2 su #517 se non risponde entro 09:00
       - [ ] Controllare alert ping-sweep dopo il blocco IP

## Buone pratiche

- Scrivere **prima** di uscire, non all'ultimo minuto.
- Il passaggio è **tra persone**, ma la fonte di verità è il ticket: il documento riassume.
- Se un caso non è chiaro, si segnala esplicitamente: "da verificare" è meglio di un silenzio.
