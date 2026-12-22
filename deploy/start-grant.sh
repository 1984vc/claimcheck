#!/bin/sh
set -eu

if [ -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] && [ -z "${CLOUDFLARE_TUNNEL_TOKEN_FILE:-}" ]; then
  echo "CLOUDFLARE_TUNNEL_TOKEN is required" >&2
  exit 1
fi

/claimcheck &
APP_PID=$!

if [ -n "${CLOUDFLARE_TUNNEL_TOKEN_FILE:-}" ]; then
  TUNNEL_TOKEN="$(cat "$CLOUDFLARE_TUNNEL_TOKEN_FILE")"
else
  TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN}"
fi

cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:20241 run --token "$TUNNEL_TOKEN" &
TUNNEL_PID=$!

shutdown() {
  kill -TERM "$APP_PID" "$TUNNEL_PID" 2>/dev/null || true
}
trap shutdown INT TERM

while kill -0 "$APP_PID" 2>/dev/null && kill -0 "$TUNNEL_PID" 2>/dev/null; do
  sleep 1
done
shutdown
wait || true
