#!/usr/bin/env bash
# Bootstrap (or repair) the osTicket API key used by the Lynx bridge.
#
# Why this exists: the bridge authenticates with X-API-Key, and osTicket checks
# the request source IP against the key. When Docker recreates the network the
# gateway changes (172.18.0.1 -> 172.21.0.1 -> ...), the stored key stops
# matching, every call returns 401, and ticketing looks broken. This script
# recomputes the current gateway and upserts the key.
#
# Usage:
#   bash docker/osticket/bootstrap_api_key.sh
#   bash docker/osticket/bootstrap_api_key.sh --print-env
set -euo pipefail

KEY="${OSTICKET_API_KEY:-LYNX-BRIDGE-KEY-2026}"
CONTAINER="${OSTICKET_DB_CONTAINER:-osticket-db-1}"
DB="${OSTICKET_DB_NAME:-osticket}"
DB_USER="${OSTICKET_DB_USER:-osticket}"
DB_PASS="${OSTICKET_DB_PASSWORD:-osticket}"
NETWORK="${OSTICKET_NETWORK:-osticket_default}"

GATEWAY="$(docker network inspect "$NETWORK" --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null | tr -d '\n')"
if [ -z "$GATEWAY" ]; then
  echo "[ERR] network '$NETWORK' not found. Start the stack first:"
  echo "      docker compose -f docker/osticket/docker-compose.yml up -d"
  exit 1
fi

if [ "${1:-}" != "--print-env" ]; then
  docker exec "$CONTAINER" mariadb -u"$DB_USER" -p"$DB_PASS" "$DB" -e "
    DELETE FROM ost_api_key WHERE apikey='$KEY';
    INSERT INTO ost_api_key
      (isactive, ipaddr, apikey, can_create_tickets, can_exec_cron, notes, updated, created)
    VALUES (1, '$GATEWAY', '$KEY', 1, 1, 'Lynx bridge (bootstrap)', NOW(), NOW());
  " >/dev/null
  echo "[OK] API key '$KEY' active for source IP $GATEWAY"
fi

echo "export OSTICKET_URL=http://localhost:8080"
echo "export OSTICKET_API_KEY=$KEY"
echo "export OSTICKET_API_PATH=/api/tickets.json"
echo "export OSTICKET_DEPT_ID=1"
echo "export OSTICKET_TOPIC_ID=1"
echo "export OSTICKET_PRIORITY_ID=2"
