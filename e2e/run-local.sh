#!/usr/bin/env bash
# Run the end-to-end tests against a local development server.
# Usage: e2e/run-local.sh /path/to/fnox   (needs go, uv, age, age-keygen)
set -euo pipefail
FNOX=${1:?path to fnox}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PORT=${PORT:-8765}
trap 'kill $SERVER 2>/dev/null || true' EXIT

(cd "$ROOT" && go build -o "$WORK/bin/" ./cmd/...)
export CLANKERKEYS_MASTER_KEY=$(head -c 32 /dev/urandom | base64)
export CLANKERKEYS_DB_PATH=$WORK/db.sqlite3
export CLANKERKEYS_PUBLIC_URL=http://127.0.0.1:$PORT
export CLANKERKEYS_TRUST_X_FORWARDED_PROTO=0
export CLANKERKEYS_DEBUG=0
cd "$ROOT/server"
uv run --quiet python manage.py migrate -v0
uv run --quiet python manage.py collectstatic --noinput -v0
uv run --quiet gunicorn clankerkeys_server.wsgi -b 127.0.0.1:$PORT --access-logfile - \
  >"$WORK/server.log" 2>&1 &
SERVER=$!
for _ in $(seq 50); do curl -sf --noproxy '*' "http://127.0.0.1:$PORT/healthz" >/dev/null && break; sleep 0.2; done

export CK_E2E_URL=http://127.0.0.1:$PORT
export CK_E2E_MANAGE="uv run --quiet --project $ROOT/server python $ROOT/server/manage.py"
export CK_E2E_LOGS="cat $WORK/server.log"
export CK_E2E_BIN=$WORK/bin CK_E2E_FNOX=$FNOX
cd "$ROOT/e2e"
uv run --quiet pytest "${@:2}"
