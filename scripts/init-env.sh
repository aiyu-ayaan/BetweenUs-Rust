#!/usr/bin/env bash
# Creates .env from .env.example with fresh random secrets and the data folders.
# Usage: scripts/init-env.sh [--force]
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -f .env && "${1:-}" != "--force" ]]; then
  echo ".env already exists; pass --force to overwrite it" >&2
  exit 1
fi

rand() { openssl rand -hex 32; }
db_password="$(openssl rand -hex 16)"
redis_password="$(openssl rand -hex 16)"

sed \
  -e "s|^BU_JWT_SECRET=.*|BU_JWT_SECRET=$(rand)|" \
  -e "s|^BU_SECRETS_KEY=.*|BU_SECRETS_KEY=$(rand)|" \
  -e "s|^BU_ESCROW_KEY=.*|BU_ESCROW_KEY=$(rand)|" \
  -e "s|^BU_TURN_SECRET=.*|BU_TURN_SECRET=$(rand)|" \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${db_password}|" \
  -e "s|^DATABASE_URL=.*|DATABASE_URL=postgres://betweenus:${db_password}@localhost:5432/betweenus|" \
  -e "s|^REDIS_PASSWORD=.*|REDIS_PASSWORD=${redis_password}|" \
  -e "s|^REDIS_URL=.*|REDIS_URL=redis://:${redis_password}@localhost:6379|" \
  -e "s|^BU_UID=.*|BU_UID=$(id -u)|" \
  -e "s|^BU_GID=.*|BU_GID=$(id -g)|" \
  .env.example > .env
chmod 600 .env

# Folders must exist before Docker mounts them, or Docker creates them as root.
mkdir -p data/media data/logs data/postgres data/backups

echo "Wrote .env and data/. Next:"
echo "  docker compose up -d --build        # server + Postgres + Redis on http://localhost:8080"
echo "  or: docker compose up -d postgres redis && cargo run -p bu-server"
echo "Back up BU_ESCROW_KEY outside the database backups (ENCRYPTION.md §1)."
