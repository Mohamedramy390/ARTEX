#!/bin/sh
set -eu
cd "$(dirname "$0")"

compose_lab() {
  target_network=$(docker network inspect purpleledger-vulnerable-link \
    --format '{{.Internal}}|{{index .Labels "com.docker.compose.project"}}' 2>/dev/null || true)
  if [ "$target_network" = "true|purpleledger-target-link" ]; then
    docker compose --project-name purpleledger-store -f compose.yaml \
      -f connection/store.override.yaml "$@"
  else
    docker compose --project-name purpleledger-store -f compose.yaml "$@"
  fi
}

compose_checks() {
  docker compose --project-name purpleledger-store-checks -f compose.yaml "$@"
}

start_engine() {
  if ! docker info >/dev/null 2>&1; then
    docker desktop start --timeout 90
  fi
}

stop_relay() {
  if [ -f .relay.pid ]; then
    relay_pid=$(cat .relay.pid)
    case "$relay_pid" in *[!0-9]*|'') echo "Invalid relay PID file" >&2; exit 1;; esac
    relay_command=$(ps -p "$relay_pid" -o command= 2>/dev/null || true)
    if [ "$relay_command" = "node $PWD/local-relay.cjs" ]; then
      kill -TERM "$relay_pid"
      for attempt in $(seq 1 10); do
        if [ ! -f .relay.pid ]; then break; fi
        sleep 1
      done
    elif [ -z "$relay_command" ]; then
      rm .relay.pid
    else
      echo "Relay PID is owned by another command. Leaving that process untouched." >&2
      exit 1
    fi
  fi
}

case "${1:-start}" in
  start)
    start_engine
    if [ ! -f .relay.pid ]; then
      compose_lab build store-vulnerable
      compose_lab up -d --no-build --wait --wait-timeout 60 store-vulnerable store-control
      exec node "$PWD/local-relay.cjs"
    fi
    echo "Relay already exists. See ./lab.sh status." >&2
    ;;
  test)
    start_engine
    # Only this disposable, independently named project is reset. The user's
    # storefront and ARTEX project retain all their data.
    trap 'compose_checks --profile checks down --volumes --timeout 10 >/dev/null 2>&1 || true' EXIT
    compose_checks --profile checks down --volumes --timeout 10
    compose_checks build store-vulnerable checks
    compose_checks up -d --no-build --wait --wait-timeout 60 store-vulnerable store-control
    compose_checks run --rm --no-deps checks
    mkdir -p artifacts
    compose_checks logs --no-color --no-log-prefix store-vulnerable store-control |
      python3 -c 'import json,sys
records=[]
for line in sys.stdin:
    try: row=json.loads(line)
    except ValueError: continue
    if row.get("exercise_run_id")=="PL-FIXTURE-01": records.append(row)
assert {r["asset_id"] for r in records}=={"pl-store-vulnerable","pl-store-control"}
assert all(r["status"]==200 for r in records)
for r in records: print(json.dumps(r))' >artifacts/correlation-events.jsonl
    ;;
  status)
    compose_lab ps -a
    ;;
  stop)
    stop_relay
    compose_lab stop store-vulnerable store-control catalog-fixture internal-fixture
    ;;
  reset)
    if [ "${2:-}" != "--confirm" ]; then
      echo "Reset removes the two lab database volumes. Use ./lab.sh reset --confirm to proceed." >&2
      exit 2
    fi
    stop_relay
    compose_lab down --volumes --timeout 10
    ;;
  *)
    echo "Usage: $0 {start|test|status|stop|reset --confirm}" >&2
    exit 2
    ;;
esac
