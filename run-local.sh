#!/bin/sh
set -eu
cd "$(dirname "$0")"
if ! test -f .env; then
    (umask 077; printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env)
fi
set -a
. ./.env
set +a
docker compose up -d --wait
export DATABASE_URL="postgresql://prism:${POSTGRES_PASSWORD}@127.0.0.1:5432/prism"
exec .venv/bin/uvicorn api:app --host 127.0.0.1 --port "${PORT:-8765}" --no-access-log
