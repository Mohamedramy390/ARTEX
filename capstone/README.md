# CNC 418 Capstone Integration Modules

Custom engineering modules added on top of ARTEX for the Integrated Cybersecurity Capstone (**CNC 418** Red Team ↔ **CNC 411** Blue Team ↔ **CNC 419** GRC).

## Architecture

```mermaid
flowchart LR
    GRC["CNC 419 GRC (or mock_grc_server.py)"] -->|"GET /api/v1/assets/profile"| Client["grc_client.py"]
    Client -->|"Prioritized Task Brief"| ARTEX["ARTEX (Red Team)"]
    ARTEX -->|"X-Exercise-Run-ID header (egress-proxy)"| Target["Isolated Lab Target"]
    ARTEX -->|"PostgreSQL findings + traffic bindings"| Exporter["exporter.py"]
    Exporter -->|"findings.json + findings.sarif (2.1.0)"| Client
    Client -->|"POST /api/v1/findings (idempotent)"| GRC
    Exporter -->|"SARIF 2.1.0 + JSON PoCs (with chains)"| Blue["CNC 411 Blue Team"]
```

## Components

| File | Purpose |
|---|---|
| `sandbox/proxy.go` + `cmd/artex-egress-proxy/main.go` | Validates `ARTEX_EXERCISE_RUN_ID` (`^[A-Za-z0-9._-]{1,80}$`) and injects `X-Exercise-Run-ID` on outbound HTTP requests. |
| `sandbox/exercise_run_id_test.go` | Go unit tests for `ValidExerciseRunID` and outbound header injection. |
| `capstone/exporter.py` | Exports ARTEX findings & ordered traffic bindings to standardized CNC 418 JSON and valid SARIF 2.1.0 (including `codeFlows` for multi-step chains), with secrets redacted by default. |
| `capstone/grc_client.py` | Pulls `GET /api/v1/assets/profile`, ranks targets by criticality/MTD/RPO/standards, and pushes `POST /api/v1/findings` with retries and idempotency keys. |
| `capstone/mock_grc_server.py` | Lightweight stdlib mock CNC 419 GRC API server with duplicate handling and per-asset risk scoring. |
| `capstone/mocks/assets_profile.json` | Synthetic enterprise asset criticality profiles matching the capstone schema. |
| `capstone/exports/` | Pre-exported synthetic lab outputs from Task #2 (`task2-findings.json`, `task2-findings.sarif`). |

## Quick Usage

### 1. Run all unit & integration tests
```bash
# Python tests (exporter + GRC bridge + mock server)
python3 -m unittest -v capstone/test_exporter.py capstone/test_grc_bridge.py

# Go tests (inside Go container if Go is not installed locally)
go test -v ./sandbox -run ExerciseRunID
```

### 2. Export ARTEX findings to JSON + SARIF 2.1.0
```bash
python3 capstone/exporter.py \
  --task-id 2 \
  --exercise-run-id EX-2026-PURPLELEDGER-001 \
  --asset-map 172.27.0.3:8000=pl-store-vulnerable \
  --out-json capstone/exports/task2-findings.json \
  --out-sarif capstone/exports/task2-findings.sarif
```

### 3. Run the mock GRC server & full Red ↔ GRC round-trip
```bash
# Terminal 1
python3 capstone/mock_grc_server.py --port 8090

# Terminal 2 — Pull prioritized asset profiles & push Task #2 findings
python3 capstone/grc_client.py sync \
  --grc-url http://127.0.0.1:8090 \
  --bundle capstone/exports/task2-findings.json

# Inspect ingested findings & risk score per asset
curl -sS http://127.0.0.1:8090/api/v1/findings | python3 -m json.tool
```

When connecting to the real CNC 419 GRC service, simply replace `--grc-url http://127.0.0.1:8090` with the peer GRC API base URL.

## Live `X-Exercise-Run-ID` Tagging
Set in `.env` and rebuild `artex-runner` + `artex-egress-proxy`:
```env
ARTEX_EXERCISE_RUN_ID=EX-2026-PURPLELEDGER-001
```
