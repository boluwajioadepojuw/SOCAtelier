#!/usr/bin/env bash
# Start Kibana for the SOCAtelier Elastic stack.
#
# Elasticsearch is expected to be up (docker compose -f docker/elastic/docker-compose.yml up -d elasticsearch).
# This script starts Kibana, waits for it, imports the Lynx dashboards and saved searches,
# and ensures the snapshot/retention policies exist.
#
# Usage: bash docker/elastic/start_kibana.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
COMPOSE_FILE="docker/elastic/docker-compose.yml"
ENV_FILE="docker/elastic/.env"

echo "Waiting for Elasticsearch..."
for i in $(seq 1 60); do
  if curl -s -o /dev/null -m 3 http://127.0.0.1:9200/; then break; fi
  sleep 2
done

if ! docker ps --format '{{.Names}}' | grep -qx kibana; then
  echo "Starting Kibana..."
  docker rm -f kibana >/dev/null 2>&1 || true
  docker compose --project-directory docker/elastic -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d --no-deps kibana
fi

echo "Waiting for Kibana..."
for i in $(seq 1 90); do
  status=$(curl -s -o /dev/null -w "%{http_code}" -m 3 http://127.0.0.1:5601/api/status || true)
  if [ "$status" = "200" ]; then break; fi
  sleep 3
done

USER=$(grep '^ELASTIC_PASSWORD=' "$ENV_FILE" | cut -d= -f2-)
KIBANA_USER=$(grep '^ES_USER=' lynx/.env | cut -d= -f2-)
KIBANA_PASS=$(grep '^ES_PASS=' lynx/.env | cut -d= -f2-)

echo "Importing dashboards..."
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'kbn-xsrf: true' \
  -F "file=@dashboards/lynx-kibana-dashboards.ndjson" \
  "http://127.0.0.1:5601/api/saved_objects/_import?overwrite=true" | head -c 300; echo

echo "Importing saved searches..."
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'kbn-xsrf: true' \
  -F "file=@dashboards/lynx-saved-searches.ndjson" \
  "http://127.0.0.1:5601/api/saved_objects/_import?overwrite=true" | head -c 300; echo

echo "Ensuring snapshot repository and policies..."
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'Content-Type: application/json' -X PUT \
  "http://127.0.0.1:9200/_snapshot/lynx_backup" \
  -d '{"type":"fs","settings":{"location":"/snapshots","compress":true}}' | head -c 200; echo
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'Content-Type: application/json' -X PUT \
  "http://127.0.0.1:9200/_ilm/policy/lynx-retention" \
  -d '{"policy":{"phases":{"hot":{"min_age":"0ms","actions":{}},"delete":{"min_age":"365d","actions":{"delete":{}}}}}}' >/dev/null
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'Content-Type: application/json' -X PUT \
  "http://127.0.0.1:9200/lynx-*/_settings" -d '{"index.lifecycle.name":"lynx-retention"}' >/dev/null
curl -s -u "$KIBANA_USER:$KIBANA_PASS" -H 'Content-Type: application/json' -X PUT \
  "http://127.0.0.1:9200/_slm/policy/lynx-daily-snapshot" -d '{
    "schedule": "0 30 2 * * ?",
    "name": "<lynx-daily-{now/d}>",
    "repository": "lynx_backup",
    "config": {"indices": "logs-*,filebeat-*,lynx-*,.internal.alerts-security.alerts-default*", "ignore_unavailable": true, "include_global_state": true, "partial": true},
    "retention": {"expire_after": "14d", "min_count": 3, "max_count": 20}
  }' >/dev/null

cat <<'EOF'

Kibana is ready: http://localhost:5601
Login: elastic / password from lynx/.env ES_PASS
Dashboards: SOC Overview, Threat Activity (Triage), Cross-Layer Correlation,
            Persistence and Evasion, Kill Chain Timeline
Saved searches: Windows logon triage, Process creation, PowerShell, NDR, Lynx detections
EOF
