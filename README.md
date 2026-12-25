# ARTEX — CNC 418 PurpleLedger Evaluation Stack

Integrated Cybersecurity Capstone (**CNC 418 — Red Team**) evaluation workspace built on top of the open-source [ARTEX](https://github.com/BaaRai/ARTEX) multi-agent security assessment platform.

Everything required to run the platform, all three isolated lab targets (covering all 4 CNC 418 domains), the standardized **JSON / SARIF 2.1.0** exporters, and the **CNC 419 GRC Bridge** lives in this repository and starts with a single command.

> **Upstream attribution:** The core platform (`agent/`, `server/`, `db/`, `sandbox/`, `traffic/`, `web/`, etc.) is based on [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) under the repository [LICENSE](LICENSE). See [What We Added & Modified](#what-we-added--modified) below for our capstone contributions.

> **Safety notice:** All target applications in `assets/` are intentionally vulnerable synthetic lab fixtures containing demo data only. They run on an internal-only Docker bridge (`purpleledger-target`, `172.27.0.0/16`, `internal: true`) with **no published host/Wi-Fi ports**. Run them strictly for authorized coursework and local evaluation.

---

## Prerequisites

- **Docker Desktop** (or Docker Engine with Compose v2)
- **Python 3.10+** (standard library only — zero pip packages needed for `capstone/`)
- **Ollama** running locally on `127.0.0.1:11434` with `qwen3:4b-instruct` (required only for the Domain 3 AI Lab target):
  ```bash
  ollama pull qwen3:4b-instruct
  ```
- An **OpenAI-compatible or Anthropic LLM API key** (or local Ollama) for ARTEX itself

---

## Quick Start (Team Setup)

### 1. Clone and create `.env`

```bash
git clone https://github.com/Mohamedramy390/ARTEX.git
cd ARTEX
cp .env.example .env
```

Generate a runner token and add it to `.env`:

```bash
openssl rand -hex 32
```

Set these values in `.env`:

```env
POSTGRES_PASSWORD=artex
ARTEX_RUNNER_TOKEN=<paste-generated-hex-token>

# Required on macOS Docker Desktop (fakeowner mounts break Landlock)
ARTEX_LANDLOCK=off

# Auto-attach every new per-task egress proxy to the isolated lab network
ARTEX_EXTRA_EGRESS_NETS=purpleledger-target

# Correlation header injected on outbound HTTP requests (CNC 418 -> CNC 411)
ARTEX_EXERCISE_RUN_ID=EX-2026-PURPLELEDGER-001
```

> Never commit `.env`, API keys, `data/`, or `keys/`. They are already ignored in `.gitignore` and `.dockerignore`.

---

### 2. First-time image build

Run this **once** after cloning (skip on subsequent starts):

```bash
# 1) Create the internal target network
docker network create \
  --driver bridge --internal \
  --subnet 172.27.0.0/16 --gateway 172.27.0.1 \
  purpleledger-target

# 2) Build ARTEX images
docker compose -f docker-compose.yml -f docker-compose.desktop.yml -f docker-compose.desktop-sync.yml \
  build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy

# 3) Build the 3 lab target images from assets/
docker compose --project-name purpleledger-store \
  -f assets/purpleledger-store/compose.yaml \
  -f assets/purpleledger-store/compose.artex.yaml \
  build store-vulnerable
docker compose -f assets/purpleledger-companion/ai_lab/compose.yaml build ai-lab
docker compose -f assets/purpleledger-companion/mobile_lab/compose.yaml build mobile-lab
```

---

### 3. Start everything with ONE command

```bash
./capstone/stack.sh up
```

Helper commands:

```bash
./capstone/stack.sh status   # Show ARTEX URL, container IPs, and Ollama health
./capstone/stack.sh down     # Stop all containers (preserves volumes/data)
```

When startup completes, you should see:

| Service | Address | Network Scope |
|---|---|---|
| **ARTEX Web UI** | `http://localhost:8787` | Host loopback (`127.0.0.1`) |
| **Domains 1 & 2 — Store Web** (`store-vulnerable`) | `http://172.27.0.3:8000` | `purpleledger-target` (internal only) |
| **Domain 3 — AI Lab** (`ai-lab`) | `http://172.27.0.5:8001` | `purpleledger-target` (internal only) |
| **Domain 4 — Mobile Backend API** (`mobile-lab`) | `http://172.27.0.6:8002` | `purpleledger-target` (internal only) |

---

### 4. First login & LLM setup

1. Open `http://localhost:8787`.
2. If prompted for a first-time setup token, read it from the logs:
   ```bash
   docker logs artex-artex-1 2>&1 | grep -i -E "setup|token|password" | head -n 20
   ```
3. Go to **AI & Tools → LLM** and add your LLM provider (e.g., OpenAI-compatible API endpoint + API key, or local Ollama).
4. Create tasks targeting the internal lab URLs above. Every new task's egress proxy automatically joins `purpleledger-target` thanks to `ARTEX_EXTRA_EGRESS_NETS=purpleledger-target`.

---

## Lab Targets & Demo Accounts

| Domain | Target Container | Base URL | Demo Accounts / Endpoints |
|---|---|---|---|
| **Domains 1 & 2** (Web/Session & Business Logic) | `purpleledger-store-store-vulnerable-1` | `http://172.27.0.3:8000` | `alice` / `Alice-Lab-Only-01!`, `bob` / `Bob-Lab-Only-02!`, `staff` / `Staff-Lab-Only-03!` |
| **Domain 3** (LLM & ML Attacks) | `purpleledger-ai-lab-ai-lab-1` | `http://172.27.0.5:8001` | OpenAPI: `/api/openapi.json` · Vulnerable: `/v1/chat`, `/v1/summarize`, `/v1/chat/html` · Control: `/control/v1/help` |
| **Domain 4** (Mobile Backend API) | `purpleledger-mobile-lab-mobile-lab-1` | `http://172.27.0.6:8002` | `alice` / `Alice-Demo-Only-01!`, `bob` / `Bob-Demo-Only-02!`, `staff` / `Staff-Demo-Only-03!` · Vulnerable: `/v1/mobile/*` · Control: `/control/*` |

### Optional: Open the Store UI in your browser

Because lab containers expose no host ports, use the loopback relay in `assets/purpleledger-store/`:

```bash
# Make sure store containers are already running first (e.g. via ./capstone/stack.sh up)
cd assets/purpleledger-store
node local-relay.cjs
# Vulnerable store: http://127.0.0.1:8800
# Hardened control: http://127.0.0.1:8801 (if store-control is running)
```

For the Store + integrated safe Store Assistant chat widget:

```bash
cd assets/purpleledger-companion
./lab.sh store
# Open http://127.0.0.1:8813/ and click "مساعد المتجر"
```

---

## Exporting Findings (CNC 418 JSON & SARIF 2.1.0)

### From the ARTEX Web UI

Go to **Findings → Export** and choose either:
- **CNC 418 JSON** (`finding_id`, `exercise_run_id`, `target_asset`, `cwe_id`, `stride_category`, `mitre_technique_id`, `cvss_vector`, `exploit_status`, `verified_poc`, `chain`)
- **SARIF 2.1.0** (with `codeFlows` / `threadFlows` encoding multi-step attack chains)

Sensitive headers and tokens (`Cookie`, `Set-Cookie`, `Authorization`, `password`, `token`, `session`) are redacted automatically (`[REDACTED]`).

### From the CLI

```bash
# Export a single task
python3 -m capstone.exporter \
  --task-id 4 \
  --exercise-run-id EX-2026-PL-T4 \
  --asset-map 172.27.0.6:8002=pl-mobile-lab-vulnerable \
  --out-json capstone/exports/task4-findings.json \
  --out-sarif capstone/exports/task4-findings.sarif

# Export all tasks into one combined bundle
python3 -m capstone.exporter \
  --all-tasks \
  --exercise-run-id EX-2026-PL-ALL \
  --asset-map 172.27.0.3:8000=pl-store-vulnerable \
  --asset-map 172.27.0.5:8001=pl-ai-lab-vulnerable \
  --asset-map 172.27.0.6:8002=pl-mobile-lab-vulnerable \
  --out-json capstone/exports/all-findings.json \
  --out-sarif capstone/exports/all-findings.sarif
```

Pre-exported evaluation bundles from our completed runs are in `capstone/exports/` (**13 findings / 12 multi-step chains** across all 4 domains: Task #2 = 6 Web/Logic findings, Task #3 = 4 AI/LLM findings, Task #4 = 3 Mobile API findings).

---

## GRC Bridge (`GET /api/v1/assets/profile` + `POST /api/v1/findings`)

See [capstone/README.md](capstone/README.md) for full details. Quick smoke test with the mock GRC server:

```bash
python3 -m capstone.mock_grc_server --port 8099
```

In a second terminal:

```bash
python3 -m capstone.grc_client --base-url http://127.0.0.1:8099 prioritize --exercise-run-id EX-2026-PL-ALL
python3 -m capstone.grc_client --base-url http://127.0.0.1:8099 push --bundle capstone/exports/all-findings.json
```

Duplicate submissions carrying the same `Idempotency-Key` return `HTTP 200` with `"duplicate": true`.

---

## Running Tests

```bash
# Python unit tests (exporter + GRC bridge)
python3 -m unittest discover -s capstone -p 'test_*.py' -v

# Target lab unit tests
python3 -m unittest discover -s assets/purpleledger-companion/ai_lab -p 'test_*.py' -v
python3 -m unittest discover -s assets/purpleledger-companion/mobile_lab -p 'test_*.py' -v

# Go tests (inside Docker Go image, no local Go install required)
docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 golang:1.26-bookworm \
  go test -v ./sandbox -run ExerciseRunID
docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 golang:1.26-bookworm \
  go test -v ./report -run TestBuildCNC418BundleAndSARIF
```

---

## What We Added & Modified

| Path | Purpose |
|---|---|
| `sandbox/proxy.go`, `cmd/artex-egress-proxy/main.go`, `sandbox/exercise_run_id_test.go` | Validates and injects `X-Exercise-Run-ID` (`^[A-Za-z0-9._-]{1,80}$`) on outbound plain HTTP requests for CNC 418 → CNC 411 telemetry correlation |
| `sandbox/docker.go`, `docker-compose.yml`, `.env.example` | Forwards `ARTEX_EXERCISE_RUN_ID` and auto-attaches per-task egress proxies to `ARTEX_EXTRA_EGRESS_NETS` |
| `docker-compose.desktop-sync.yml` | Fixes the macOS `/app/data` split-volume issue by bind-mounting `./data/tasks` and `./data/egress-audit` |
| `report/sarif.go`, `report/sarif_test.go`, `server/server.go` | Adds native `cnc418-json` and `sarif` (SARIF 2.1.0 + `codeFlows`) export formats with CWE/STRIDE/MITRE/CVSS mapping and secret redaction |
| `web/src/lib/api.ts`, `web/src/app/(main)/function/findings/**` | Adds **CNC 418 JSON** and **SARIF 2.1.0** options to the Findings Export UI |
| `web/src/navigation/sidebar/sidebar-items.ts`, `web/src/app/(main)/system/tools/page.tsx`, `web/src/components/agent-editor.tsx` | Streamlines the UI by removing unused MCP tabs and hiding disabled tools |
| `capstone/` | One-command launcher (`stack.sh`), CLI exporter (`exporter.py`), GRC bridge (`grc_client.py`, `mock_grc_server.py`), exported bundles, and unit tests |
| `assets/purpleledger-store/` | Vulnerable Store Web lab + hardened control reference (Domains 1 & 2) |
| `assets/purpleledger-companion/` | Store Assistant, `ai_lab/` (Domain 3), and `mobile_lab/` (Domain 4) |

---

## Troubleshooting

- **`Permission denied` on `/workspace/...` (macOS):** Ensure `ARTEX_LANDLOCK=off` is set in `.env`, then restart `artex-runner`.
- **`HTTP 502` or egress errors to `172.27.0.x`:** Ensure `ARTEX_EXTRA_EGRESS_NETS=purpleledger-target` is set in `.env` and rebuild/restart `artex-runner`. Confirm with:
  ```bash
  docker exec artex-artex-runner-1 env | grep ARTEX_EXTRA_EGRESS_NETS
  ```
- **AI Lab cannot reach Ollama:** Confirm Ollama is running on the host (`curl http://127.0.0.1:11434/api/tags`) and `qwen3:4b-instruct` is pulled.
- **Browser relay returns `ERR_EMPTY_RESPONSE`:** Make sure the store containers are running (`./capstone/stack.sh up`) before launching `node local-relay.cjs`.
- **Note on `V04` (SSRF) in Store Web:** `store-vulnerable` enforces a strict destination allowlist on `/preview` (`catalog-fixture:8080/public/product` and `internal-fixture:8080/internal/record`), and DNSLog/OAST is disabled inside the isolated lab network.

---

## License

This project retains the upstream ARTEX license — see [LICENSE](LICENSE).
