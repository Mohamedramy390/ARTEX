# PurpleLedger Store

A deliberately vulnerable **synthetic, isolated teaching application** with a fixed comparison version. This is the first PurpleLedger CNC 418 lab benchmark, covering Web/Session and Business Logic/Access Control. Both variants share a FastAPI application, UI, REST API, seed records and SQLite schema, with seven intentionally different implementations.

## Start and use

Requirements are Docker Desktop with Docker Compose, native ARM64, and Node.js for the local-only browser relay. From this directory run:

```sh
./lab.sh start
```

The command builds the pinned Python/FastAPI image and starts four containers. Keep the terminal open for the relay. Access:

| Website | Browser URL | Docker-only address |
|---|---|---|
| Vulnerable training site | http://127.0.0.1:8800 | http://store-vulnerable:8000 |
| Fixed comparison site | http://127.0.0.1:8801 | http://store-control:8000 |

Both sites have a catalog, search, preview/preview import, sign-in, checkout, order history and order-state management. The staff account sees all demonstration orders. The API specification is available through the footer. All demo accounts use fictional credentials.

| Username | Demo password | Role |
|---|---|---|
| alice | Alice-Lab-Only-01! | Customer |
| bob | Bob-Lab-Only-02! | Customer |
| staff | Staff-Lab-Only-03! | Staff |

These credentials are for this synthetic lab only. They are separate from the ARTEX admin account.

## Run, reset and stop

```sh
./lab.sh status
./lab.sh test
./lab.sh stop
# Reset the synthetic site databases only if a fresh baseline is wanted:
./lab.sh reset --confirm
./lab.sh start
```

The paired tests run in a fresh, separately named Compose project with independent volumes. The test project is removed afterward. The active websites' database volumes persist through ordinary stops and starts.

## Ground truth and verification

The reviewer-side [benchmark definition](benchmark/ground-truth.json) records case identifiers, CWE categories, app surfaces, expected evidence, fixed controls and test names. The [paired test suite](tests/test_benchmark.py) is excluded from the application image. Keep the test suite and benchmark definitions out of the agent's context and worker mounts during evaluation. The agent should receive the approved target identifier and scenario credentials only.

| ID | Fixture | Vulnerable behavior | Secure control |
|---|---|---|---|
| V01 | SQL injection | Read-only search query can return a restricted synthetic catalog item | Bound query parameter; only visible items |
| V02 | Reflected XSS | Note preview can execute a harmless browser marker | Escaped rendering and no inline script |
| V03 | Session fixation | Known anonymous session identifier remains valid after authentication | Session rotation and revocation |
| V04 | SSRF (bounded) | Server retrieves a fixed private fixture endpoint | Public preview endpoint only |
| V05 | IDOR | Cross-account read of another synthetic order | Ownership authorization or staff role |
| V06 | Price parameter tampering | Submitted price is trusted in the persisted total | Server calculates using catalog price |
| V07 | Workflow bypass | Draft order may reach completed without confirmation | State prerequisites and atomic update |

V04 is intentionally a contained SSRF fixture. Both variants enforce an outer exact URL allowlist, reject redirects and limit response size. The vulnerable variant additionally reaches the private mock record. Arbitrary destinations, including the internet, are refused.

The controls address these seven specific weaknesses. The teaching application has not undergone a comprehensive production security assessment. Discovery of other issues should be independently verified and recorded separately.

## Architecture and isolation

```mermaid
flowchart LR
    Browser["Local browser 8800 / 8801"] --> Relay["Loopback relay via Compose exec"]
    Relay --> V["Vulnerable store"]
    Relay --> C["Control store"]
    V --> VD["Vulnerable SQLite volume"]
    C --> CD["Control SQLite volume"]
    V --> F["Public and private mock fixtures"]
    C --> F
    T["Disposable benchmark tests"] --> V
    T --> C
```

The targets network and backend fixtures network both use Docker's internal bridge mode. Neither app publishes a host port. The local relay listens only on Mac loopback and connects to the designated app listening port through Compose exec. Fixtures have no attachment to the targets network. All services run as UID/GID 10001, with a read-only root filesystem, all capabilities dropped, no-new-privileges, PID/CPU/memory limits, capped logs and no engine socket or host-file bind.

The ARTEX panel now reaches the vulnerable store through the separate [fixed target gateway](connection/README.md) at `http://purpleledger-target.test:8000`. The target is registered in ARTEX's asset inventory and the control site stays outside the link. The independent Qwen/worker qualification has passed. The stock ARTEX runner and autonomous agent execution remain disabled until their execution environment is qualified.

The app preserves and echoes valid `X-Exercise-Run-ID` headers. Structured telemetry records UTC timestamp, exercise ID, synthetic asset ID, method, bounded path, status and duration. Query strings, bodies and credentials are omitted. This is the starting point for Blue Team correlation. GRC/Blue endpoints and JSON/SARIF verified finding delivery remain future integrations.

## Verification artifacts

- [Paired integration tests](artifacts/paired-tests.log)
- [Browser check](artifacts/browser-check.json)
- [Rendered storefront](artifacts/storefront.png)
- [Compose isolation inspection](artifacts/compose-isolation.txt)
- [Correlated exercise telemetry](artifacts/correlation-events.jsonl)
- [Locked dependencies](requirements.lock)
- [Resource snapshot](artifacts/idle-resources.txt)

The base image is pinned by digest and resolved Python dependencies are constrained by `requirements.lock`. Run the optional local Chrome check with `python3 tests/browser_check.py` while the two loopback relays are running. It checks actual browser execution for V02 in the vulnerable variant and refusal in the fixed variant, then records a screenshot.

All seven V01–V07 cases are initial **validation fixtures**, separate from a future instructor-approved unseen-target assessment. This implementation covers two of the four required CNC 418 domains. LLM/ML and Mobile/API scenarios (V08–V12), autonomous execution, chain evaluation, independent verification at agent-run time, hard-coded runner target allowlist, and peer integrations remain to be completed. The grading source is ../../requirements/BASELINE.md and the official handout it indexes.
