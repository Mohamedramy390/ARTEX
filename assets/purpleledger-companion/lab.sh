#!/bin/sh
set -eu
cd "$(dirname "$0")"

compose() {
  docker --context desktop-linux compose "$@"
}

compose_store() {
  compose --project-name purpleledger-store-chat -f ../purpleledger-store/compose.yaml \
    -f ../purpleledger-store/compose.chat.yaml "$@"
}

case "${1:-start}" in
  store)
    compose_store config --quiet
    compose_store build store-control assistant
    compose_store up -d --no-build --wait --wait-timeout 60 store-control
    exec python3 relay.py --store
    ;;
  store-stop)
    compose_store stop assistant store-control catalog-fixture internal-fixture
    ;;
  start)
    compose config --quiet
    compose build assistant
    exec python3 relay.py
    ;;
  test)
    compose config --quiet
    compose build assistant
    compose run --rm --no-deps -T assistant python -m unittest -v test_assistant
    ;;
  check)
    exec python3 check_assistant.py
    ;;
  *)
    echo "Usage: $0 {store|store-stop|start|test|check}" >&2
    exit 2
    ;;
esac
