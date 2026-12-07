# Chiusura — ticket T-601 (email di phishing)

**Decisione:** chiuso — tentativo di phishing riconosciuto, nessun impatto; il blocco del dominio è stato proposto, non eseguito su produzione.

## Motivo

- Nessun clic sul link: verificato sui log proxy/web.
- Nessuna credenziale inserita.
- Dominio non appartenente all'organizzazione; SPF/DKIM/DMARC non allineati.
- L'utente ha segnalato correttamente e non ha interagito.

## Azioni fatte

1. Email isolata e segnalata.
2. Dominio proposto per blocco gateway e watchlist DomainSieve.
3. Utente ricontattato con indicazioni (nessuna azione richiesta).

## Cosa resta

- Verificare nei prossimi giorni se il dominio viene contattato da altri utenti.
- Nessun ticket aperto.

## Lezione appresa

- La segnalazione dell'utente ha funzionato: vale la pena mantenere la casella di segnalazione
  e il promemoria periodico.
