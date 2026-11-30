#!/usr/bin/env bash
# Runs BetweenUs locally: Postgres and Redis in Docker, bu-server through cargo.
# There is no client to start yet (the UI is Phase 3 in development/TODO.md).
# Usage: ./run.sh          start the databases and the server (Ctrl+C stops the server)
#        ./run.sh stop     stop the databases
set -euo pipefail
cd "$(dirname "$0")"

case "${1:-start}" in
  start)
    [[ -f .env ]] || scripts/init-env.sh
    docker compose up -d --wait postgres redis
    echo "Server: http://localhost:8080  Swagger UI: http://localhost:8080/api/docs"
    exec cargo run -p bu-server
    ;;
  stop)
    docker compose stop postgres redis
    ;;
  *)
    echo "usage: ./run.sh [start|stop]" >&2
    exit 2
    ;;
esac
