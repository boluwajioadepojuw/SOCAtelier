# Pacchetto di escalation — ticket T-604

**Destinatario:** L2 SOC / Incident Response
**Ora escalation:** 28/11/2026 11:35 (Europe/Rome)
**Priorità:** P1
**Stato ticket:** aperto, in carico a L2
**Analista L1:** turno mattina

## 1. Cosa e' successo (sintesi in tre righe)

Alle 11:18 su WIN-SOC-01 e' stato creato l'account locale **svc_backup2** con net.exe da una
shell; alle 11:19 l'account e' stato aggiunto al gruppo **Administrators**. L'account non e'
nell'inventario degli account approvati e non c'e' un change associato.

## 2. Timeline (Europe/Rome)

| Ora | Evento | Fonte |
| --- | --- | --- |
| 11:18:44 | net.exe user svc_backup2 /add — padre cmd.exe | Sysmon EID 1 (Elastic) |
| 11:19:02 | net localgroup administrators svc_backup2 /add | Sysmon EID 1 |
| 11:19:10 | Alert Sigma lynx-account-created | Elastic Security |
| 11:23 | Presa in carico e validazione | Ticket T-604 |
| 11:35 | Escalation a L2 | Questo pacchetto |

## 3. Asset e utente

- Host: WIN-SOC-01, 10.77.20.10, Windows 10, macchina di test del laboratorio.
- Utente che esegue: admin.lab (sessione interattiva non giustificata).
- Account creato: svc_backup2 (non approvato, nessun login successivo).

## 4. Evidenza

Query eseguita:

    index=* EventCode=1 Image="*\\net.exe" CommandLine="*svc_backup2*"

Risultato: due eventi, riportati in timeline. Righe di comando complete allegate al ticket.

Altri controlli:
- Change calendar: nessuna attivita' pianificata.
- Inventario account: svc_backup2 assente.
- Login dell'account: nessuno.
- Altri host: nessuna occorrenza.

## 5. Azioni gia' fatte

- Nessun contenimento: l'account non e' stato disabilitato (potrebbe servire all'analisi).
- Evidenze raccolte e ticket aggiornato.
- Host non isolato: macchina di test, nessun servizio esposto.

## 6. Ipotesi

Creazione di account di servizio per persistenza (T1136.001). Possibile uso successivo per
accesso privilegiato. Da verificare se admin.lab e' compromesso o se c'e' un insider.

## 7. Cosa serve da L2

1. Analisi della sessione di admin.lab (origine, autenticazione, eventuale malware).
2. Verifica hash dei processi coinvolti.
3. Decisione su disabilitazione account e isolamento host.
4. Indicazione se aprire un caso incident.

## 8. Se L2 non risponde entro 30 minuti

- Sollecitare il referente di turno.
- Non chiudere il ticket; aggiornare il passaggio di consegne.
