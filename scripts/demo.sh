#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Isolated from production .env and the production Compose project.
export BACKEND=http://origin:8000 SERVER_NAME=localhost BIND_ADDRESS=127.0.0.1
export HTTP_PORT="${DEMO_HTTP_PORT:-18080}" HTTPS_PORT="${DEMO_HTTPS_PORT:-18443}"
export MODSEC_RULE_ENGINE="${DEMO_MODE:-DetectionOnly}" NGINX_ALWAYS_TLS_REDIRECT=off
exec docker compose --env-file /dev/null -p waf-demo -f compose.yaml -f compose.demo.yaml "$@"
