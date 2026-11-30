#!/usr/bin/env bash
# Creates demo accounts test1..testN (test<N>@betweenus.com) on the LOCAL server.
# Every demo user has the password Admin@123. The password is public, so never
# create these accounts on a server other people can reach.
# Usage: scripts/demo-users.sh [count]     (default 1; the server must be running)
# Note: on an empty database the first account registered becomes server admin.
set -euo pipefail
cd "$(dirname "$0")/.."

count="${1:-1}"
if ! [[ "$count" =~ ^[1-9][0-9]{0,2}$ ]]; then
  echo "usage: scripts/demo-users.sh [count 1-999]" >&2
  exit 2
fi

# Always localhost: only the port can differ.
port="$(sed -n 's/^BU_HTTP_PORT=\([0-9][0-9]*\).*/\1/p' .env 2>/dev/null || true)"
base="http://127.0.0.1:${port:-8080}"
password='Admin@123'

curl -fsS -m 5 "$base/healthz" >/dev/null || {
  echo "server is not running at $base; start it with ./run.sh" >&2
  exit 1
}

body="$(mktemp)"
trap 'rm -f "$body"' EXIT
for n in $(seq 1 "$count"); do
  email="test${n}@betweenus.com"
  status="$(curl -sS -m 30 -o "$body" -w '%{http_code}' "$base/api/auth/register" \
    -H 'content-type: application/json' \
    -d "{\"username\":\"test${n}\",\"email\":\"${email}\",\"password\":\"${password}\"}")"
  case "$status" in
    2??) echo "created  $email" ;;
    409) echo "exists   $email" ;;
    *)
      echo "failed   $email: HTTP $status $(cat "$body")" >&2
      exit 1
      ;;
  esac
done
echo "All demo users have the password $password"
