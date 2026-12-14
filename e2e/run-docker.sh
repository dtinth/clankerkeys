#!/usr/bin/env bash
# Run the end-to-end tests against a Docker image of the server.
# Usage: e2e/run-docker.sh IMAGE /path/to/fnox /path/to/bin [pytest args...]
#   bin holds clankerkeys and age-plugin-clankerkeys. Set DOCKER="sudo docker" if needed.
set -euo pipefail
IMAGE=${1:?image}; FNOX=${2:?fnox}; BIN=${3:?bin dir}
DOCKER=${DOCKER:-docker}
NAME=clankerkeys-e2e-$$
PORT=${PORT:-8000}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cleanup() { $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true; $DOCKER volume rm "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

$DOCKER run -d --name "$NAME" -p "127.0.0.1:$PORT:8000" -v "$NAME:/data" \
  -e CLANKERKEYS_MASTER_KEY="$(head -c 32 /dev/urandom | base64)" \
  -e CLANKERKEYS_PUBLIC_URL="http://127.0.0.1:$PORT" \
  -e CLANKERKEYS_TRUST_X_FORWARDED_PROTO=0 \
  "$IMAGE" >/dev/null
for i in $(seq 60); do
  [ "$($DOCKER inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] && break
  [ "$i" = 60 ] && { $DOCKER logs "$NAME"; echo "server did not become healthy"; exit 1; }
  sleep 1
done
echo "server is healthy"

export CK_E2E_URL=http://127.0.0.1:$PORT
export CK_E2E_MANAGE="$DOCKER exec -i $NAME python manage.py"
export CK_E2E_LOGS="$DOCKER logs $NAME"
export CK_E2E_BIN=$BIN CK_E2E_FNOX=$FNOX
cd "$ROOT/e2e"
status=0
uv run --quiet pytest "${@:4}" || status=$?
if [ -n "${CK_E2E_ARTIFACTS:-}" ]; then
  mkdir -p "$CK_E2E_ARTIFACTS" && $DOCKER logs "$NAME" >"$CK_E2E_ARTIFACTS/server.log" 2>&1 || true
fi
exit $status
