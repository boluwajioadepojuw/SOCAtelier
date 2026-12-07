# Chiusura — ticket T-603 (PowerShell codificato)

**Decisione:** chiuso — attivita' amministrativa documentata.

## Motivo

- Comando decodificato: script di deployment noto.
- Processo padre: job di amministrazione presente nel calendario delle attivita'.
- Finestra temporale coincidente con la manutenzione programmata.
- Nessuna connessione esterna sospetta.
- Presente solo sull'host previsto.

## Azioni fatte

1. Decodifica del comando e annotazione nel ticket.
2. Verifica del change calendar e dell'utente.
3. Proposta di filtro per il job (riduzione falsi positivi).

## Cosa resta

- Ticket di tuning per il detection team.
- Se lo stesso comando compare su un host diverso, trattarlo come sospetto.

## Lezione appresa

- "PowerShell codificato" non e' automaticamente malevolo: il contesto (padre, calendario,
  utente, rete) decide. Il filtro va proposto, non applicato in autonomia.
