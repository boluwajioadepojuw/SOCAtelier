# SOP — Gestione di un alert (SOC L1)

**Scopo:** definire il ciclo standard con cui un analista L1 prende in carico un alert,
dallo arrivo alla chiusura o all'escalation.
**Ambito:** alert provenienti da SIEM, EDR/NDR e dashboard di monitoraggio del laboratorio.
**Tempo massimo di presa in carico:** 15 minuti dall'arrivo (P1 5 minuti).

## Passi

### 1. Ricezione e presa in carico (0-5 min)
- Aprire il ticket associato all'alert (o crearne uno se manca) con: data/ora, sorgente,
  regola che ha generato l'alert, host e utente coinvolti.
- Assegnare una **priorità provvisoria** secondo TICKET-CLASSIFICATION.md.
- Verificare se esiste già un ticket aperto per lo stesso host/regola: in tal caso unire
  l'evidenza e non duplicare.

### 2. Validazione dell'alert (5-15 min)
- L'alert è reale o è un falso positivo noto?
- Controllare la regola che ha generato l'alert: logsource, campo, condizione.
- Confrontare con i falsi positivi documentati nell'articolo KB della regola.
- **Decisione:** se falso positivo noto -> chiudere con motivazione e proporre il filtro;
  altrimenti proseguire.

### 3. Scope (15-30 min)
Raccogliere sempre:
- **Host:** nome, IP, ruolo, criticità dell'asset.
- **Utente:** account coinvolto, privilegi, ultimo accesso.
- **Processo:** albero dei processi, padre, riga di comando (quando disponibile).
- **Rete:** connessioni in uscita/in ingresso, IP e porte, dominio contattato.
- **Tempo:** primo evento, ultimo evento, durata.
- **Correlazione:** altri alert dello stesso host o dello stesso utente nella finestra.

### 4. Classificazione e ticket (entro 30 min)
- Classificare il caso con la categoria corretta (vedi TICKET-CLASSIFICATION.md).
- Aggiornare la priorità da provvisoria a definitiva.
- Scrivere nel ticket: cosa è stato verificato, con quali query, con quale esito.

### 5. Primo intervento (solo azioni previste)
Azioni consentite a L1:
- isolare un endpoint **non critico** con approvazione del referente di turno;
- bloccare un IP/dominio sul gateway quando previsto dalla procedura;
- disabilitare un account solo su richiesta esplicita del referente di turno.

**Azioni vietate senza escalation:** isolare server critici, cancellare file o log,
riavviare apparati di rete, modificare regole di detection.

### 6. Escalation o chiusura
- **Escalation** se si verifica una condizione della matrice (vedi ESCALATION-MATRIX.md):
  preparare il pacchetto di evidenza e passare il ticket a L2.
- **Chiusura** se falso positivo o attività autorizzata: documentare la motivazione e la
  proposta di tuning della regola.

### 7. Scrittura finale
- Ogni caso chiuso o escalato lascia: timeline, evidenze, azioni, esito.
- Se emerge una lezione (nuovo falso positivo, nuova query utile), aggiornare la KB.

## Checklist rapida (da incollare nel ticket)

    [ ] Alert validato
    [ ] Host / utente / processo identificati
    [ ] Scope rete verificato
    [ ] Priorità assegnata
    [ ] Evidenze allegate (timestamp + query)
    [ ] Azione di primo intervento eseguita o motivata
    [ ] Escalation o chiusura con motivazione
    [ ] Passaggio di consegne aggiornato

## Esempio dal laboratorio

Caso **CASE-014 / ticket #512**: 28 tentativi di login falliti su `web01` in 42 secondi.
Validato l'alert, verificato che non ci fossero login riusciti (evento 4624), scoped
l'IP sorgente, applicato il blocco IP, ticket chiuso con timeline. Vedi
[`investigation-reports/IR-007`](../investigation-reports/IR-007/).
