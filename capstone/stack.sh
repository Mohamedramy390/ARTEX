#!/usr/bin/env bash
set -euo pipefail

# One-command launcher for the CNC 418 PurpleLedger + ARTEX evaluation stack.
# Usage:
#   ./capstone/stack.sh up       # Start network, ARTEX, and all 3 lab targets (default)
#   ./capstone/stack.sh status   # Show running containers and purpleledger-target IPs
#   ./capstone/stack.sh down     # Stop all lab targets and ARTEX (keeps volumes/data)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

STORE_DIR="${STORE_DIR:-$ARTEX_DIR/assets/purpleledger-store}"
COMPANION_DIR="${COMPANION_DIR:-$ARTEX_DIR/assets/purpleledger-companion}"
TARGET_NET="purpleledger-target"
TARGET_SUBNET="172.27.0.0/16"
TARGET_GATEWAY="172.27.0.1"

ACTION="${1:-up}"

require_docker() {
  if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker is not running. Start Docker Desktop first." >&2
    exit 1
  fi
}

ensure_network() {
  if ! docker network inspect "$TARGET_NET" >/dev/null 2>&1; then
    echo "[+] Creating internal Docker network: $TARGET_NET ($TARGET_SUBNET)"
    docker network create \
      --driver bridge \
      --internal \
      --subnet "$TARGET_SUBNET" \
      --gateway "$TARGET_GATEWAY" \
      "$TARGET_NET" >/dev/null
  else
    echo "[=] Network $TARGET_NET already exists"
  fi
}

artex_compose() {
  docker compose \
    -f "$ARTEX_DIR/docker-compose.yml" \
    -f "$ARTEX_DIR/docker-compose.desktop.yml" \
    -f "$ARTEX_DIR/docker-compose.desktop-sync.yml" \
    "$@"
}

store_compose() {
  docker compose \
    --project-name purpleledger-store \
    -f "$STORE_DIR/compose.yaml" \
    -f "$STORE_DIR/compose.artex.yaml" \
    "$@"
}

ai_compose() {
  docker compose -f "$COMPANION_DIR/ai_lab/compose.yaml" "$@"
}

mobile_compose() {
  docker compose -f "$COMPANION_DIR/mobile_lab/compose.yaml" "$@"
}

print_status() {
  echo
  echo "=== ARTEX UI ==="
  echo "  http://localhost:8787"
  echo
  echo "=== Containers on $TARGET_NET ==="
  if docker network inspect "$TARGET_NET" >/dev/null 2>&1; then
    docker network inspect "$TARGET_NET" \
      --format '{{range .Containers}}{{printf "  %-42s %s\n" .Name .IPv4Address}}{{end}}' | sort
  else
    echo "  (network not created)"
  fi
  echo
  echo "=== Target Endpoints (internal) ==="
  local store_ip ai_ip mobile_ip
  store_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-store-store-vulnerable-1 2>/dev/null || true)"
  ai_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-ai-lab-ai-lab-1 2>/dev/null || true)"
  mobile_ip="$(docker inspect -f '{{with index .NetworkSettings.Networks "purpleledger-target"}}{{.IPAddress}}{{end}}' purpleledger-mobile-lab-mobile-lab-1 2>/dev/null || true)"
  echo "  Domains 1 & 2 (Store Web) : http://${store_ip:-DOWN}:8000"
  echo "  Domain 3      (AI Lab)    : http://${ai_ip:-DOWN}:8001"
  echo "  Domain 4      (Mobile API): http://${mobile_ip:-DOWN}:8002"
  echo
  if curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    echo "[=] Ollama on Mac (127.0.0.1:11434): OK"
  else
    echo "[!] Ollama on Mac (127.0.0.1:11434): not reachable (needed for AI Lab)"
  fi
}

case "$ACTION" in
  up)
    require_docker
    ensure_network

    echo "[+] Starting ARTEX stack..."
    artex_compose up -d --no-build

    echo "[+] Starting Store target (Domains 1 & 2, vulnerable + fixtures only)..."
    store_compose up -d --no-build --wait --wait-timeout 60 catalog-fixture internal-fixture store-vulnerable

    echo "[+] Starting AI Lab target (Domain 3)..."
    ai_compose up -d --no-build --wait --wait-timeout 60 ai-lab

    echo "[+] Starting Mobile Lab target (Domain 4)..."
    mobile_compose up -d --no-build --wait --wait-timeout 60 mobile-lab

    print_status
    ;;
  status)
    require_docker
    print_status
    ;;
  down)
    require_docker
    echo "[+] Stopping Mobile Lab, AI Lab, Store target, and ARTEX..."
    mobile_compose stop || true
    ai_compose stop || true
    store_compose stop store-vulnerable store-control catalog-fixture internal-fixture || true
    artex_compose stop || true
    echo "[=] All stopped (data volumes preserved)."
    ;;
  *)
    echo "Usage: $0 {up|status|down}" >&2
    exit 2
    ;;
esac
