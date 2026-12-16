#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PYTHONUTF8=1

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

HOST="${DB_MCP_HOST:-0.0.0.0}"
PORT="${DB_MCP_PORT:-8095}"
TRANSPORT="${DB_MCP_TRANSPORT:-http}"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT/.venv/bin/python"
else
  PYTHON_BIN="python3"
fi

if [[ ! -f "$ROOT/data/demo_dba.db" ]]; then
  "$PYTHON_BIN" server.py --init-demo-db
fi

exec "$PYTHON_BIN" server.py --transport "$TRANSPORT" --host "$HOST" --port "$PORT"
