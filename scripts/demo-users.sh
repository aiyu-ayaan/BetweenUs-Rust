#!/usr/bin/env bash
# Creates demo accounts test<N> (test<N>@betweenus.com) on the LOCAL server.
# Every demo user has the password Admin@123. The password is public, so never
# create these accounts on a server other people can reach.
# Usage: scripts/demo-users.sh           create the next free test<N>
#        scripts/demo-users.sh <count>   make sure test1..test<count> exist
# The server must be running. On an empty database the first account registered
# becomes server admin.
set -euo pipefail
cd "$(dirname "$0")/.."

count="${1:-}"
if [[ -n "$count" && ! "$count" =~ ^[1-9][0-9]{0,2}$ ]]; then
  echo "usage: scripts/demo-users.sh [count 1-999]" >&2
  exit 2
fi

env_value() { sed -n "s/^$1=[\"']\{0,1\}\([^\"'[:space:]]*\).*/\1/p" .env 2>/dev/null || true; }

# A server with a public address also answers on localhost: refuse it.
public_url="$(env_value BU_PUBLIC_URL)"
if [[ -n "$public_url" && ! "$public_url" =~ ^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?/?$ ]]; then
  echo "refusing: BU_PUBLIC_URL in .env is not localhost, so this server may be public" >&2
  exit 1
fi

port="$(env_value BU_HTTP_PORT)"
base="http://127.0.0.1:${port:-8080}"
password='Admin@123'

curl -fsS -m 5 "$base/healthz" >/dev/null || {
  echo "server is not running at $base; start it with ./run.sh" >&2
  exit 1
}

body="$(mktemp)"
trap 'rm -f "$body"' EXIT

# register <n>: 0 when created, 1 when the account exists; exits on any other answer.
register() {
  local email="test$1@betweenus.com" status
  status="$(curl -sS -m 30 -o "$body" -w '%{http_code}' "$base/api/auth/register" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"test$1\",\"email\":\"${email}\",\"password\":\"${password}\"}")"
  case "$status" in
    2??) echo "created  $email" ;;
    409) return 1 ;;
    *)
      echo "failed   $email: HTTP $status $(cat "$body")" >&2
      exit 1
      ;;
  esac
}

if [[ -n "$count" ]]; then
  for n in $(seq 1 "$count"); do
    register "$n" || echo "exists   test${n}@betweenus.com"
  done
else
  created=""
  for n in $(seq 1 999); do
    if register "$n"; then
      created=yes
      break
    fi
  done
  [[ -n "$created" ]] || { echo "test1..test999 all exist" >&2; exit 1; }
fi
echo "All demo users have the password $password"
