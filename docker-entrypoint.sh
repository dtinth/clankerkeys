#!/bin/sh
# serve (default): apply migrations, then run the web server.
# anything else:   run a manage.py command, e.g. `createsuperuser` or `generate_master_key`.
set -e
cd /app
if [ "$#" -eq 0 ] || [ "$1" = "serve" ]; then
  python manage.py migrate --noinput
  exec gunicorn clankerkeys_server.wsgi \
    --bind "0.0.0.0:${PORT:-8000}" \
    --workers "${GUNICORN_WORKERS:-2}" --threads "${GUNICORN_THREADS:-4}" \
    --access-logfile - --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-*}"
fi
exec python manage.py "$@"
