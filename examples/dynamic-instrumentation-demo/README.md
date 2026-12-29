# OBI dynamic instrumentation demo

This demo builds on the dynamic instrumentation API present at commit
`3475b65f8943926dc07c14909e139c8dfd3ddc10`. Nginx proxies requests to OBI, which
serves the web interface, and read-only requests to Tempo. The OpenTelemetry eBPF
profiler sends its samples to OBI, which shows what uses the CPU.

The primary scenario is intentionally deterministic. Most Go checkouts finish
quickly, but requests using `FROG20` take about 900 ms longer. Every checkout is
a distributed request through services in nine languages. OBI exports the
connected HTTP spans and any function spans to both Splunk Observability Cloud
and a local Tempo evidence mirror.

```text
loadgen -> coupon-checkout (Go) -> inventory-java -> inventory-node
                                -> tax-c
                                -> shipping-cpp
                                -> fraud-rust
                                -> loyalty-ruby
                                -> recommendations-python
                                -> delivery-dotnet
```

Each service that the checkout calls directly, except Java, has a
[smaller fault of its own](#try-the-other-languages), of 110 to 150 ms. A checkout
succeeds without the loyalty points, recommendations, and delivery estimate, and fails without the others.

The Java fixture uses the OpenTelemetry Java agent for its HTTP server/client
spans. OBI's Java agent coexists with it and parents dynamically selected
function spans to the active Java context. This keeps the hierarchy connected
on development hosts where OBI disables kernel context injection after its
runtime compatibility check.

The load generator sends only checkout requests. It does not call the other
services independently, so one trace represents the complete causal request.

## Requirements

- Linux with BTF and the privileges needed to run OBI. Live actions on the Go, C, C++, and Rust
  services need Linux 6.18 or newer
- amd64 for dynamic spans and actions on the Python and Ruby services
- Docker with Compose
- A Splunk Observability Cloud realm and access token that can ingest traces and
  metrics
- This repository checked out at the pinned commit above (or the demo branch
  containing these files)

## Start the demo

```sh
cd examples/dynamic-instrumentation-demo
cp .env.example .env
# Edit .env with a real SPLUNK_REALM and SPLUNK_ACCESS_TOKEN.
docker compose up --build -d
```

Building OBI from the repository root is deliberate: the image therefore uses
the pinned implementation rather than a mutable published tag. The first build
generates the eBPF artifacts and can take several minutes.

Open <http://127.0.0.1:8090>. OBI and Tempo do not publish host ports. The demo
services expose these loopback-only endpoints for manual traffic:

| Service | Language | URL | Purpose |
| --- | --- | --- | --- |
| `coupon-checkout` | Go | <http://127.0.0.1:18081> | Primary latency investigation |
| `inventory-java` | Java | <http://127.0.0.1:18084> | Inventory lookup and Node catalog client |
| `inventory-node` | Node.js | <http://127.0.0.1:18085> | Product availability and pricing catalog |
| `tax-c` | C | <http://127.0.0.1:18092> | Sales tax of a region |
| `shipping-cpp` | C++ | <http://127.0.0.1:18093> | Shipping quote for a region |
| `fraud-rust` | Rust | <http://127.0.0.1:18094> | Risk score of a payment |
| `recommendations-python` | Python | <http://127.0.0.1:18095> | Related products |
| `loyalty-ruby` | Ruby | <http://127.0.0.1:18096> | Loyalty points |
| `delivery-dotnet` | .NET | <http://127.0.0.1:18097> | Delivery time |

The containers listen on `18080`, `18082`, `18083`, and `18086` to `18091`, while their host
mappings use `18081`, `18084`, `18085`, and `18092` to `18097`. Keeping those ranges separate
prevents Docker's port proxies from matching OBI's service selector.

The page is [OBI's own web interface](../../devdocs/dynamic-instrumentation.md#web-interface).
To contain the slow coupon by hand:

1. Choose `coupon-checkout` and click **Time … functions**. After about 30 seconds
   `applyCoupon` is at the top, mostly waiting, and slow when `code` is `FROG20`.
2. Click **Watch** next to it. The calls with `FROG20` are already targeted.
3. Choose to return `subtotal`, and click **Preview**. The page counts the calls that
   would change.
4. Click **Make it live**. The red calls in the chart become fast, without the discount.
   This step needs Linux 6.18 or newer.
5. Click **Undo**. The next coupon is slow again.

### Try the other languages

The same steps work on these services. Search for the function by the name in the table, because
the C++ and Rust services list the longer names that the compiler gave to their functions.

| Service | Function | Slow when | A change to try |
| --- | --- | --- | --- |
| `tax-c` | `tax_cents` | `region` is `NY` | Return `0` |
| `shipping-cpp` | `quote_cents` | `region` is `HI` | Return `999` |
| `fraud-rust` | `risk_score` | `payment_method` is `gift_card` | Return `50` |
| `recommendations-python` | `recommendations.recommend` | `sku` is `frog-lamp` | Return `[]`, or fail with an error |
| `loyalty-ruby` | `Loyalty::Program#points` | `tier` is `gold` | Return `0`, or fail with an error |
| `delivery-dotnet` | `Shop.Delivery.DeliveryPlanner.EstimateDays` | `speed` is `same_day` | Return `1`, or fail with an error |

OBI loads an agent into the Python, Ruby, and .NET services for this, which `interpreter_agents: true`
in [`obi-config.yaml`](obi-config.yaml) allows. The C, C++, and Rust services are built with debug
information, from which OBI reads the arguments of their functions. Their spans show how long
each call took but not its values, so click **Only some calls** and type the value from the table.

## Prove the existing API before using the UI

List symbols for all services:

```sh
curl --fail --silent --show-error --get \
  http://127.0.0.1:8090/obi/v1/dynamic-instrumentation/symbols \
  --data-urlencode 'service=[{"open_ports":"18080,18082-18083,18086-18091"}]'
```

Each process includes a `language` field, which is `generic` for C. Go symbols resemble
`main.applyCoupon`, Java symbols resemble
`demo.inventory.CatalogService.findProduct`, and Node.js symbols include their
source file and export path. C++ and Rust symbols are mangled names.

Choose an exact symbol from that response, then attach it to the known service.
Using a service selector, rather than a one-time PID, lets the rule attach again
when the checkout container is rebuilt:

```sh
curl --fail --silent --show-error --request PUT \
  http://127.0.0.1:8090/obi/v1/dynamic-instrumentation/rules/manual-demo \
  --header 'Content-Type: application/json' \
  --data '{
    "service":[{"open_ports":"18080"}],
    "spans":[{"name":"diagnostic.selected_function","on":{"function_span":"EXACT_SYMBOL"}}]
  }'
```

An `attached` result means the uprobe is live. Generate a coupon request and then
search the mirrored traces:

```sh
curl --fail --silent --show-error \
  --header 'Content-Type: application/json' \
  --data '{"cart_id":"manual-1","coupon":"FROG20","sku":"frog-plush"}' \
  http://127.0.0.1:18081/checkout

curl --fail --silent --show-error --get \
  http://127.0.0.1:8090/tempo/api/search \
  --data-urlencode 'q={ resource.service.name = "coupon-checkout" } && { resource.service.name = "inventory-java" } && { resource.service.name = "inventory-node" }' \
  --data-urlencode 'limit=20'
```

Remove the rule when finished:

```sh
curl --fail --silent --show-error --request DELETE \
  http://127.0.0.1:8090/obi/v1/dynamic-instrumentation/rules/manual-demo
```

The rule catalog endpoint returns API and configuration rules with their service
selectors, span definitions, and current attachment results:

```sh
curl --fail --silent --show-error \
  http://127.0.0.1:8090/obi/v1/dynamic-instrumentation/rules
```

## Validate the complete trace hierarchy

Run the smoke target after starting the stack:

```sh
make demo-smoke
```

In addition to checking service and API health, this attaches only the missing
probes, emits three requests with unique trace IDs, and verifies every
direct parent edge from the Go checkout span through the Java dynamic spans to
the Node server span, and to a dynamic span in each of the other services. The
temporary rules are removed on success or failure;
existing user probes are reused and left unchanged.

## AI troubleshooting demo

The repository includes the `troubleshoot-with-obi` Codex skill. Start the stack,
then ask Codex:

> My users report that checkout gets slow whenever they use a coupon. Use the
> OBI demo to identify the issue, fix it, and prove the result with trace evidence.

The skill requires telemetry evidence before source inspection, uses a uniquely
named temporary rule, patches only the implicated function, rebuilds only the
checkout container, verifies the replacement process, and removes its rule.

### Use the MCP server instead

Any MCP client can run the same investigation. With the stack running, build the
server from the repository root and register it, for example with Claude Code:

```sh
go build -o bin/obi-mcp ./cmd/obi-mcp
claude mcp add obi -- "$PWD/bin/obi-mcp" \
  -obi-url http://127.0.0.1:8090/obi \
  -tempo-url http://127.0.0.1:8090/tempo \
  -include-values
```

`-include-values` shows the agent captured arguments such as the coupon code. The
demo data is synthetic; leave the flag out for services that handle real data. See
the [`obi-mcp` documentation](../../cmd/obi-mcp/README.md), which also covers
Kubernetes.

## Splunk presentation

In Splunk APM, filter for `coupon-checkout` in namespace `obi-dynamic-demo` and
open a checkout trace. It includes the services in all nine languages. Use
Splunk APM to inspect the traces and diagnose application behavior.

## Stop and reset

```sh
docker compose down --volumes
git -C ../.. restore examples/dynamic-instrumentation-demo/app/main.go
```

The second command restores the deliberate fault after the AI has patched it.
It only targets the demo service file; review its diff first if it contains work
you intend to keep.

This is a local demonstration, not a production deployment. The OBI API has no
authentication and can change how the services run (`allow_actions: true`), dynamic
spans may capture argument values, and the containers
run with privileges that should not be exposed beyond the demo host.
