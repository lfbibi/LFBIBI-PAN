#!/bin/bash
set -e
cd "$(dirname "$0")"
set -a; . ./.env; set +a
exec .venv/bin/uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8770}" --workers 1
