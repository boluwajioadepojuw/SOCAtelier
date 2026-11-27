#!/usr/bin/env bash
# Start the investigation console backend (FastAPI) against the local Elasticsearch.
#
# Reads lynx/.env when present (ES + osTicket bridge settings), so the same
# command works with a password-protected cluster or a security-disabled one:
#   cp lynx/.env.example lynx/.env   # then edit
#   bash lynx/start_lynx.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$HERE/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$HERE/.env"
  set +a
fi
export ES_URL="${ES_URL:-http://localhost:9200}"
export ES_USER="${ES_USER:-elastic}"
export ES_PASS="${ES_PASS:-}"
if [ -z "$ES_PASS" ]; then
  echo "[note] ES_PASS is empty: ok if Elasticsearch has security disabled, otherwise set it in lynx/.env"
fi
cd "$HERE/backend_lynx_console"
python3 -m uvicorn server:app --host 0.0.0.0 --port 8000
