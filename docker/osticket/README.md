# osTicket — the ticketing step of the L1 loop

Lynx records the decision (category, priority, notes, escalation pack) and asks
osTicket for a ticket **only when the analyst clicks "open ticket"** for one
case. No bulk export, no automatic closure.

## Start it

    docker compose -f docker/osticket/docker-compose.yml up -d
    # first boot installs osTicket: http://localhost:8080  (admin: ostadmin / Osticket1!)

## Wire the API key (the step that usually breaks)

osTicket authenticates the API with an API key **and checks the request source
IP**. When Docker recreates the network the gateway changes and a previously
working key starts returning 401. Repair it with:

    bash docker/osticket/bootstrap_api_key.sh

That prints the environment the backend needs:

    export OSTICKET_URL=http://localhost:8080
    export OSTICKET_API_KEY=LYNX-BRIDGE-KEY-2026
    export OSTICKET_API_PATH=/api/tickets.json
    export OSTICKET_DEPT_ID=1
    export OSTICKET_TOPIC_ID=1
    export OSTICKET_PRIORITY_ID=2

Restart the backend with those exported, then click "Open osTicket ticket" in
the console. The Tickets tab shows the real ticket number as a link.

## Endpoint facts (learned the hard way)

| Thing | Value |
| --- | --- |
| API path | /api/tickets.json (201 Created). /api/http.php/tickets.json answers 400 "URL not supported" on this image |
| Auth header | X-API-Key: <key> |
| Key table | ost_api_key (apikey, ipaddr, can_create_tickets) |
| Closed query | ost_ticket.status_id joins ost_ticket_status.name = 'closed'. There is no ost_ticket.status column |
| Defaults that exist | dept 1 = Support, priority 1 low / 2 normal / 3 high / 4 emergency, topic 1 = General Inquiry |

## Verify without the console

    KEY=LYNX-BRIDGE-KEY-2026
    curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:8080/api/tickets.json \
      -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
      -d '{"alert":"1","autorespond":"0","source":"API","name":"Lynx","email":"soc@example.com",
           "subject":"probe","message":"probe","dept_id":"1","topic_id":"1","priority_id":"2"}'
    # 201 = working. 401 = key/IP mismatch (run bootstrap). 400 = payload problem.

## If osTicket is not running

The bridge is optional by design: the console falls back to a local ticket
record (L-0001, system=lynx-local) with the reason attached, so the
manual-ticketing workflow still works and nothing pretends to be a real ticket.


## Requesters and organisations

The osTicket User Directory is the list of people who requested tickets, not
the agents. Requesters created from the API start as "Guest" until they have a
portal account. The setup script creates portal accounts for the real requesters
and places them in organisations:

| Requester | Organisation | Tickets |
|---|---|---|
| Lynx Detection | Lynx SOC | 14 case tickets |
| Elena Ricci | Finance | 1 phishing report |
| Luca Bianchi | Engineering | 1 MFA ticket |
| Sara Conti | Operations | 1 drive outage |

Requester portal login (for demo purposes): email address above and
password LynxUser1!.
