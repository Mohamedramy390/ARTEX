# PurpleLedger target connection

This gateway connects the existing isolated ARTEX Qwen panel to the deliberately vulnerable Store fixture. The registered URL in ARTEX is `http://purpleledger-target.test:8000`. It resolves only on the internal Docker link. The human browser continues to use 127.0.0.1:8800 for the vulnerable store and 127.0.0.1:8801 for the control.

## Topology

Three internal bridges separate the roles.

- `purpleledger-artex-link` contains the ARTEX panel and gateway.
- `purpleledger-vulnerable-link` contains the gateway and vulnerable store.
- `purpleledger-worker-link` contains the gateway and a disposable qualification worker only during qualification.
- The control site does not join either network. The private preview fixture remains on its existing separate backend network. The gateway is not on the original storefront network or ARTEX database network.

The gateway runs as an unprivileged read-only container, without a socket, host bind, published port, or privileged capabilities. It forwards approved HTTP paths only to a single fixed upstream `store-vulnerable:8000`. Other Host values, absolute URLs, unrecognized paths, generic proxy methods, oversized payloads and cross-origin redirects are rejected. Query strings and bounded request bodies are forwarded to the intended lab service. Tagged requests are auditable without recording credentials or request bodies.

This is a functioning target connection and an independent fixed-destination policy. The current ARTEX panel remains in required sandbox mode with no runner, and the ARTEX Qwen relay remains in tool-free inference mode.

## Start and verify

The gateway is a separate Compose project. If it is stopped, start it from this directory:

```sh
docker compose up -d --build gateway
```

The site's `../lab.sh start` includes the target link for the vulnerable service when the gateway-created internal network exists. The separate ARTEX evaluation launcher includes `compose.target.yaml` when its internal link exists. Neither normal launcher attaches to a network with an unexpected owner or non-internal setting.

The corresponding overlays are [store.override.yaml](store.override.yaml) and [panel.override.yaml](panel.override.yaml). Both preserve the original database and application data volumes. The company and approved service are saved in ARTEX's inventory, and no task was created. The registration helper inspects the private operator-link gateway and grants its exact current IPv4 /32 in addition to the domain. If its address changes, run the registration helper again with no existing tasks. It replaces only the prior recorded exact gateway scope and refuses unfamiliar rules or additional peers.

```sh
python3 verify.py
```

Outputs are saved in [verification.json](artifacts/verification.json) and [registered-target.json](artifacts/registered-target.json). The verification requests only the benign health and ordinary catalog endpoints, then checks refusals using synthetic disallowed strings. It verifies membership and absence of host/sock mounts without probing external targets.

## Native ARTEX WebFetch qualification

```sh
./test-webfetch.sh
```

This compiles the pinned upstream agent package using the existing evaluation Dockerfile and a test-only Go overlay. The temporary test container joins only the worker link. ARTEX's actual WebFetch scope guard refused a domain-only private target, succeeded on the benign health route when the worker-link gateway's exact private IP was included, and refused an unrelated synthetic hostname. The original source clone remains clean. See [native WebFetch result](artifacts/native-webfetch.log) and [correlated gateway logs](artifacts/tagged-gateway-events.jsonl).

The gateway has distinct IP addresses on its operator and worker networks. The registered scope is specifically the operator-side address, suitable for the panel-side link. A future dedicated ARTEX runner must verify the effective gateway identity and exact IP separately from its own sandbox networks. Do not reuse a broad CIDR or rely on domain approval alone.

## Worker and model qualification

```sh
docker compose --profile checks build qualification
python3 qualify-worker.py
```

The separate Qwen test asks the local model to select one read-only synthetic tool. On a matching tool and argument, application code invokes the fixed Compose qualification worker. This unprivileged transient container can reach the vulnerable Store only through the gateway. It checks health, normal catalog access, normal synthetic login and logout, and scope refusals. It is removed on completion. No model-generated command or external target is executed.

The completed [worker qualification](artifacts/worker-qualification.json) demonstrates the local Qwen → bounded tool → isolated worker → lab target → evidence round trip. [Qwen capability test](artifacts/qwen-tool-qualification.json) confirms the installed model advertises tool capability. These are preliminary qualifications outside the ARTEX autonomous agent runtime.

## Sandbox runner qualification

The pinned ARTEX runner's Docker backend requires a working engine endpoint. The Mac currently has only the everyday Docker Desktop engine configured. The full runner's worker and model-tool behavior have not been enabled. Before independent agent-run evaluation, decide on the dedicated runner environment, ensure the worker's only permitted destination is this gateway, and validate negative scope cases and resource limits. Keep the required runner mode enabled in ARTEX. Do not substitute a fake health endpoint or a degraded local-execution mode.
