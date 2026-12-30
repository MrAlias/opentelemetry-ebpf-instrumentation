# Dynamic instrumentation

Dynamic instrumentation adds internal spans to running processes without restarting
OBI. OBI discovers processes and instruments native/Go functions with uprobes.
For Java, its injectable Byte Buddy agent instruments methods with enter/exit advice.
For Node.js, its injected agent wraps exported CommonJS functions and methods.
For Python, Ruby, and .NET, an agent that OBI loads on demand replaces the functions.
Configure it separately from application discovery and log enrichment:

```yaml
dynamic_instrumentation:
  enabled: true
  listen_address: 0.0.0.0:8089
  rules:
    - service:
        - exe_path: "*/checkout"
      spans:
        - name: checkout.place_order
          on:
            function_span: "main.(*Checkout).PlaceOrder"
```

Enable the feature at startup, even if `rules` is initially empty. A nonempty
`rules` list or `listen_address` also enables it. Use OBI's usual trace exporter
configuration to send these spans. Dynamic selection respects the existing
application discovery exclusions.

Each `service` entry uses OBI's glob discovery criteria. Entries are alternatives;
fields within an entry must all match. Examples include `target_pids: [1234]`
(host PIDs), `exe_path: "*/checkout"`, `open_ports: "8080-8089"`, `cmd_args`,
`languages`, `k8s_namespace`, `k8s_pod_name`, `k8s_service_name`, and pod label or
annotation selectors. Kubernetes selectors require Kubernetes discovery to be
enabled. A Kubernetes Service matches pods in its namespace through its selector,
including headless Services. Selectorless Services do not identify processes.

Function patterns support `*`, `?`, character classes, and alternatives such as
`main.{read,write}`. An exact symbol wins over glob expansion, so a Go pointer
receiver such as `main.(*Checkout).PlaceOrder` works literally. Inlined functions
without a separately emitted body cannot be probed. Go's runtime function table
also permits name resolution in stripped executables.

Go handler factories can be inlined while their returned closures remain as
symbols such as `std.Setup.HTTPHandler.func1`. To instrument those closures, use
`*HTTPHandler*`; `*HTTPHandler` only matches symbols ending in `HTTPHandler`.

## API

The HTTP listener is optional and does not require authentication. Set
`listen_address: 0.0.0.0:8089` to accept connections on all IPv4 interfaces, or
`listen_address: "[::]:8089"` for IPv6. External controllers use OBI's reachable
address in place of `127.0.0.1` in the examples below.
In a DaemonSet, send requests to OBI on the node hosting the selected workload.
OBI does not forward rules between nodes.

Create or replace a named rule:

```sh
curl -X PUT http://127.0.0.1:8089/v1/dynamic-instrumentation/rules/checkout \
  -H 'Content-Type: application/json' \
  -d '{
    "service": [{"k8s_namespace": "shop", "k8s_service_name": "checkout"}],
    "spans": [{"name": "checkout.call", "on": {"function_span": "main.*Order*"}}]
  }'
```

`POST /v1/dynamic-instrumentation/probes` accepts the same body and returns a
stable rule ID derived from it. Rules remain active for processes discovered
later, until removed or OBI exits. API rules are held in memory.

Set `"instrument": true` to have OBI instrument the selected processes even when the rule
has no spans or actions. This starts OBI on a process that its configuration does not
select, unless the configuration excludes it. When no rule selects such a process anymore,
OBI stops instrumenting it:

```sh
curl -X PUT http://127.0.0.1:8089/v1/dynamic-instrumentation/rules/start-billing \
  -H 'Content-Type: application/json' \
  -d '{"service": [{"open_ports": "8085"}], "instrument": true}'
```

Both endpoints accept a `ttl` query parameter, such as `?ttl=15m`, that removes
the rule and its probes after that time. The response and the rule listing then
include `expires_at`. Applying the rule again replaces its expiry; without `ttl`
the rule does not expire. This is separate from the `ttl` configuration option.

The response contains `id` and a `probes` list with the host PID, resolved function,
span name, OpenTelemetry service name and namespace, status, and any error.
`attached` means the kernel accepted a uprobe attachment or the Java agent
successfully retransformed the selected methods, or the Node agent wrapped the
selected exports; it does not guarantee that
the function has executed or that an exporter delivered its spans.

| HTTP status | Meaning |
| --- | --- |
| 200 | All reported probes attached. |
| 202 | Discovery is still pending after `request_timeout`; the rule remains active. |
| 207 | At least one resolved target failed; inspect each result's `error`. |
| 400 / 422 | Malformed request or invalid criteria. |

List the probes managed by this API and file rules, optionally filtering with a
URL-encoded JSON `service` array:

```sh
curl --get http://127.0.0.1:8089/v1/dynamic-instrumentation/probes \
  --data-urlencode 'service=[{"target_pids":[1234]}]'
```

List the discovered processes without reading their symbols, optionally with the
same filter. `ready` is false while OBI has not attached to the process, during
which its probes stay pending. `metadata` holds the process's values for the
`service` fields of the same name, such as `k8s_deployment_name`:

```sh
curl http://127.0.0.1:8089/v1/dynamic-instrumentation/processes
```

List the available function symbols in each matching process's main executable,
loaded Java methods, or supported Node.js exports, using the same `service` selectors:

```sh
curl --get http://127.0.0.1:8089/v1/dynamic-instrumentation/symbols \
  --data-urlencode 'service=[{"open_ports":"8081","k8s_namespace":"froggies-demo"}]'
```

The `service` array is required. This read-only endpoint works for processes OBI
has discovered before any instrumentation rule or probe is attached. It returns
all resolvable function names, including Go runtime symbols in stripped binaries,
grouped by host PID and sorted by PID and symbol name:

```json
{
  "processes": [
    {
      "pid": 1234,
      "service_name": "testserver",
      "service_namespace": "froggies-demo",
      "symbols": ["main.HTTPHandler", "main.echo", "main.echoAsync"]
    }
  ]
}
```

C++ and Rust symbols are mangled. For these, `names` maps each symbol to a readable name, such as
`fraud::scoring::risk_score`. For C, C++, and Rust, `own_symbols` lists the functions of the
application itself, without libraries and the runtime. OBI tells them apart by the paths of their
source files, which need debug information (`-g`, or `debug = true` in the Cargo profile). Without
it, or with more than 128 MB of it, OBI goes by the names: a Rust function counts as the
application's when its crate has a `main` function, so other crates of a workspace count as
libraries.

A stripped C, C++, or Rust executable has no names. Its functions are then listed by their address
in the file, such as `fraud+0x1a40`, and `stripped` is true. OBI finds them in the unwind tables,
which stripping keeps. Spans work with these names. Actions do not, because they need the debug
information. Some limits apply:

- The addresses change with every build, so do not keep them in a configuration file.
- `own_symbols` includes the libraries that are linked into the executable.
- Executables built with `-fno-asynchronous-unwind-tables` have no such tables.
- `addr2line -f -e <file with debug information> 0x1a40` tells the name.

To get the names back, keep the debug information of the same build in the container of the
service or of OBI, at the path that debuggers use:
`/usr/lib/debug/.build-id/<first 2 digits of the build ID>/<the other digits>.debug`. `objcopy
--only-keep-debug` creates such a file. Restart OBI after adding it. A build without debug
information that is not stripped, which is the default of `cargo build --release`, keeps its names.
Go also keeps them when stripped, but OBI has to know the exact Go version to read them.

Use a symbol, not its readable name, in `on.function_span` or `on.function_noret`.
Service name and namespace are empty until OBI assigns the process a service.
HTTP 200 with `{"processes":[]}` means no discovered process matches the filter.
Invalid or missing selectors return HTTP 400. If a process exits, changes its
executable, or its symbols cannot be read, HTTP 207 retains successful results
and includes an `error` and an empty `symbols` array for each failed process.
Attachment success is reported separately by the probes API.

Show the arguments and results of one function, for each matching process:

```sh
curl --get http://127.0.0.1:8089/v1/dynamic-instrumentation/signature \
  --data-urlencode 'service=[{"open_ports":"18080"}]' \
  --data-urlencode 'function=main.applyCoupon'
```

Each argument has the `name` that rules and captured values use (`arg0`), and the
`parameter` name and `type` from the source code. `kind` tells which values an action
accepts for it: `bool`, `int`, `uint`, `decimal`, `string`, `any` (JSON), `nilable` (only
`zero`), or `float` and `opaque` (none). `action_error` explains why actions cannot target
the function, and `live_error` why they only work as dry runs. `can_fail` tells whether
`skip.error` works.
Methods can include their receiver as `arg0`: use the names as they are returned.
Signatures of Go, C, C++, and Rust functions need debug information in the executable.

List the latest calls of the functions that have spans, optionally for one `service`
or `function`. Each entry has the 100 most recent and the 20 slowest calls since its
probe was attached, with duration, trace ID, and captured values. OBI holds them in
memory and drops them with the probe. Add `values=false` to leave out the captured
values:

```sh
curl http://127.0.0.1:8089/v1/dynamic-instrumentation/calls
```

`GET /v1/dynamic-instrumentation/capabilities` reports whether actions are `allowed`
by the configuration, and whether Go, C, C++, and Rust actions can run `live` on this kernel or only as dry
runs, with the `reason` when they cannot. `live_error` of a signature covers every language.

Remove a specific function, or a glob of functions, from matching processes:

```sh
curl -X DELETE http://127.0.0.1:8089/v1/dynamic-instrumentation/probes \
  -H 'Content-Type: application/json' \
  -d '{"service":[{"target_pids":[1234]}],"function":"main.*Order*"}'
```

This suppresses those functions for those process instances until a matching API
rule is applied again or an updated file ruleset requests them. Remove an entire API rule with
`DELETE /v1/dynamic-instrumentation/rules/checkout`. A probe shared with another
rule remains attached until all owners release it. Listing uses OBI's attachment
metadata and excludes its predefined language and protocol probes.

The earlier prober API remains available at `/v1/probes`: PUT accepts `generation`,
`pid`, ELF file `offset`, `span_name`, and optional `ttl_seconds`. GET lists these
legacy probes and DELETE removes one by ID. These are entry-only marker spans;
the named-function API above resolves addresses and return sites inside OBI.

## Actions

An action changes how a function of a Go, C, C++, Rust, Java, Node.js, Python, Ruby, or .NET
process executes, to contain a failure while a fix rolls out. It can skip the function or replace its arguments, optionally only for
calls whose arguments match. The process is not restarted or patched on disk, and
removing the action restores the original behavior on the next call.

Actions are disabled by default. Set `dynamic_instrumentation.allow_actions: true`
at startup to accept them. The API has no authentication, so anyone who can reach
`listen_address` can then change instrumented services: bind it to loopback or
restrict access to it.

This rule stops running a slow coupon lookup and charges the undiscounted subtotal:

```sh
curl -X PUT http://127.0.0.1:8089/v1/dynamic-instrumentation/rules/bypass-coupon \
  -H 'Content-Type: application/json' \
  -d '{
    "service": [{"open_ports": "18080"}],
    "actions": [{
      "name": "bypass-coupon",
      "function": "main.applyCoupon",
      "when": [{"arg": "arg0", "op": "equals", "value": "FROG20"}],
      "skip": {"returns": ["arg1"]},
      "ttl": "30m",
      "dry_run": true
    }]
  }'
```

Apply it with `dry_run` first, compare `matched` with `calls` in the actions
endpoint, then apply it again without `dry_run`.

| Field | Meaning |
| --- | --- |
| `function` | Exact symbol. Globs are not expanded. |
| `when` | Up to four conditions that must all hold: `equals`, `not_equals`, `greater_than`, or `less_than`. Strings support the first two and are limited to 64 bytes. |
| `skip.returns` | Returns to the caller without running the function. Needs one value for each result: a boolean or integer, the name of an argument to pass through, or `zero`. |
| `skip.error` | Makes the function fail with this message instead of returning. Not for Go, C, C++, and Rust. |
| `set_args` | Runs the function with replaced arguments, using the same values. For example `{"arg0": "100"}` lowers a limit. |
| `dry_run` | Counts matching calls without changing them. |
| `ttl` | Time until the action stops, `1h` by default. Applying the rule again restarts it. |

The `?ttl=` query parameter of the rule also applies: an action stops at whichever
expiry comes first. Without that parameter the spans of the rule outlive its actions.

Exactly one of `skip` and `set_args` is required. Arguments use the names of
function spans, so a value captured as `arg0` in a span is `arg0` in an action. A
rule can contain both `spans` and `actions`. A span on a skipped function is still
exported, with a duration near zero, and can report the replaced values.

`GET /v1/dynamic-instrumentation/actions` lists attached actions with their
expiry and counters. It accepts the same `service` filter as the probes endpoint.
The counters are probe hits: Go enters a function again after growing its stack or
preempting it, so they can slightly exceed the number of logical calls.
Delete the rule to remove its actions; `DELETE .../probes` does not affect them.

A function of a process has one action at a time. The rule that attached it keeps it, and an
action of another rule reports `function already has an action`. If that other rule still exists
when the first one ends, its action takes over, so delete it if you no longer want it.

Actions stop when the rule is deleted, when `ttl` passes, and when OBI exits,
including after a crash. The expiry is also checked inside the process, so it holds
even if OBI hangs. OBI logs each action it attaches or removes.

### Go actions

BPF programs change the registers that hold the arguments and results.

OBI refuses an action when it cannot prove which registers to write:

- the signature is unknown, which includes plain functions in stripped executables;
- the compiler inlined the function into callers, because those calls would bypass
  the action;
- a value is a struct, an array, or is passed on the stack;
- the function is generic, or belongs to the runtime, `sync`, `syscall`, or an
  internal package.

Nonempty strings, pointers, slices, and errors cannot be constructed. `zero`
returns nil for them, so a skipped function can report success but cannot return
an error. Check that callers handle the value: a nil pointer with a nil error often
panics. Skipping also omits side effects such as releasing a lock. An argument
whose memory cannot be read does not match, and the call runs unchanged.

Changing registers requires Linux 6.18 or newer. Some vendor kernels disable it.
Dry runs do not change registers and work on the kernels that support dynamic spans.

### C, C++, and Rust actions

These work like Go actions, with the same kernel requirement. OBI reads the signature and the
registers from the DWARF debug information of the main executable, so build with `-g`, or
`debug = true` in the Cargo profile. Functions of shared libraries cannot be changed. Symbols
are the mangled names that the symbols endpoint lists.

- Conditions on strings work for `char*`, `&str`, and references or pointers to the
  `std::string` of libstdc++. `char*` strings are compared up to the first NUL.
- `zero` is null for a C pointer or `char*`, `None` for an `Option<&T>`, and an empty `&str`.
  References have no zero value.
- Structs, C++ objects, and `Result` are passed in ways that OBI does not write. A function
  that returns one cannot be skipped, but can still get other arguments. An argument that
  follows a small struct cannot be used, because its register is not known.
- A skipped function does not free the values it owns, so a Rust function that takes a
  `String` leaks it.
- OBI refuses functions that the compiler inlined, cloned, or gave another calling convention,
  and functions that never return. It also refuses to replace an argument when GCC's
  `-fipa-ra` optimization, on from `-O2`, lets callers rely on its register.
- An optimizing compiler can use what it knows about a function in the same source file. When
  a function always returns `true`, for example, its callers may ignore another value.

### Java and Node.js actions

The agent that OBI injects for dynamic spans carries out these actions, so they work on
every kernel that supports dynamic spans. OBI renews an action every 5 seconds. The agent
stops it after 30 seconds without a renewal, so an action can outlive a crash of OBI by
that long.

For Java:

- constants can be booleans, numbers, characters, `String`, and `BigDecimal`, with their
  boxed types. Other types accept `zero`, which is null, or an argument of a compatible type;
- `zero` is `0` or an empty string for the types above, even when they are boxed;
- `skip.error` throws an `IllegalStateException`;
- a null argument matches no condition, not even `not_equals`;
- overloaded methods are refused, because their names are the same;
- `returns: ["zero"]` on a method that returns a future gives the caller null, not a
  completed future.

For Node.js:

- constants are JSON, such as `7`, `null`, or `{"ok":true}`. Text that is not valid JSON is a
  string, and `zero` is `undefined`;
- a condition or a replaced argument uses the type of the argument that was passed. When the
  value does not fit that type, the call runs unchanged;
- an `async` function returns a promise of the value, or one that rejects with `skip.error`.
  A plain function that returns a promise returns the value itself;
- the limits of dynamic spans apply: only CommonJS exports can be changed, and callers that
  copied the function before the action was attached keep the original.

### Python and Ruby actions

The [agent that records spans](#python-and-ruby-functions-and-values) carries out these actions
too, so set `interpreter_agents: true` along with `allow_actions: true`. Any kernel that OBI
supports works. As for Java and Node.js, an action stops 30 seconds after OBI last renewed it.

- Constants are JSON, such as `7`, `null`, or `{"ok":true}`. Text that is not valid JSON is a
  string, and `zero` is `None` or `nil`. A condition or a replaced argument uses the type of the
  argument that was passed. When the value does not fit that type, the call runs unchanged.
- `skip.error` raises a `RuntimeError`.
- In Python, arguments are numbered in the order of the parameters, and `self` is `arg0`. An action
  changes the function below its decorators. Coroutines are supported, generators are not.
- In Ruby, `arg0` is the first parameter, and keywords follow the positional ones. A default that
  the caller did not pass matches no condition.

### .NET actions

The [agent that records spans](#net-methods-and-values) carries out these actions too, with the same
settings, expiry, and kernels as for Python and Ruby.

- Constants can be booleans, numbers, characters, strings, enum names, and `Guid`, also when they
  are nullable. Other types accept `zero`, which is null or an empty struct, or an argument of a
  compatible type. OBI refuses a value that does not fit.
- For a method that returns a `Task` or `ValueTask`, `skip.returns` is the value that awaiting it
  gives. `skip.error` makes the task fail.
- `skip.error` throws an `InvalidOperationException`.
- A null argument matches no condition, not even `not_equals`.
- Overloaded methods are refused, because their names are the same.
- Values of a generic type parameter, references such as `out` parameters, and types such as
  `Span<T>` cannot be set or compared.

To run the live tests of native actions on a supported kernel:

```sh
sudo go test -tags privileged_tests -run '^TestLiveAction' ./pkg/ebpf
```

## Web interface

OBI serves a page at the address of the API, such as <http://127.0.0.1:8089>. Use it to
do by hand what an [agent](#ai-agents) does, or to see and undo what an agent did.

1. **Find** a function: choose a service, then search its functions.
2. **Watch** its calls. The page shows how long each call takes and which values it
   carries. This adds a span rule that expires after 15 minutes.
3. **Change** what it does. Click a value to target the calls that have
   it, then skip those calls or replace an argument. In languages with exceptions, a
   skipped call can also fail with an error. A change always starts as a preview.
   Once you make it live, it stays at the top of every page with its **Undo** button.

When you do not know which function to look at, choose a service and click
**Time … functions**. For 20 seconds the page puts a span on up to 100 of the functions
listed, then ranks them by the time that requests spent in each one, without the time spent
in other listed functions. It also names an argument value whose calls are clearly slower.
That takes at least three calls with the value. When a value looks slow in fewer calls, timing
goes on until there are three, for up to 60 seconds in total.
**Watch** opens the function with that value filled in. Functions called more than 1000
times a second are left out, and so is work outside a request, such as waiting for the next
connection. OBI keeps the last 100 calls of each function, so on a busy
service the result is a sample that can miss the longest requests.

For async Rust, such as services on Tokio, do not rely on this ranking. A span covers one poll of
an async function and not the time it awaits, and one thread works on many requests, so OBI can
assign the time to the wrong one. **What uses the CPU** is not affected.

To look at a process that OBI does not observe, click **Add a service**, find it, and click
**Start**. OBI also records its requests from then on. To undo it, click **Stop** on the
start page.

The start page lists everything that runs, whoever started it. Rules from the configuration
file are shown but can only be removed there.

The page of an OBI covers the node it runs on. For a whole cluster, or several OBIs, run
[`obi-mcp -ui`](../cmd/obi-mcp/README.md#web-interface) on your computer.

The page has no sign-in, like the API, and shows captured arguments and results. Keep the
address on `127.0.0.1` or a trusted network. OBI refuses requests that a web page of another
site makes to the API.

When several probes are on one function, the kernel runs the newest first. A span that is
older than a live change therefore records the values the change wrote, and a skipped
call can lack an argument. The page attaches its own span again after a change goes live, so
its calls keep the original arguments.

## CPU profiles

With the [OpenTelemetry eBPF profiler](https://github.com/open-telemetry/opentelemetry-ebpf-profiler)
on the same node, the page also shows which functions use the CPU, and whether a slow Go
function computes or waits. The profiler sees every function without a span, so in a service
with more than 100 functions it also chooses which ones to time. This makes it possible to find
slow functions in a [stripped executable](#api), where names cannot guide the choice. There, the
page also shows the caller of each slow function, because a library function such as `sleep`
looks like the service's own.

With the `offcpu` probe, the profiler also samples threads that wait. OBI then times functions that
are slow without using the CPU, and the page shows what a function waits in, such as `recv`. This
works for code that blocks its thread. It does not see goroutines or async Rust tasks that wait,
because they leave their thread.

OBI receives profiles as OTLP over HTTP at `/v1development/profiles` on the API address. It
needs no setting for that, and keeps the samples of the processes it observes for two minutes
in memory. Configure the profiler like this:

```yaml
receivers:
  profiling:
    obi_process_ctx: true
    probes: [offcpu]
extensions:
  offcpu:
    threshold: 0.1 # the share of waits to sample
exporters:
  otlp_http:
    endpoint: http://127.0.0.1:8089
service:
  extensions: [offcpu]
  pipelines:
    profiles:
      receivers: [profiling]
      exporters: [otlp_http]
```

`obi_process_ctx` links samples to spans, dynamic ones included. In containers, mount the
host's `/sys/fs/bpf` into both OBI and the profiler, and run both in the host's PID namespace.
The profiler also needs the host's `/sys/kernel/tracing`, and exits at startup without it.

`GET /v1/dynamic-instrumentation/profile` returns the sampled stacks of the processes that
`service` selects. `samples` counts how often a stack was on the CPU, and `wait_ns` is the time of
its sampled waits. `profiler_active` tells whether a profiler sent data in the last 2 minutes,
so that an idle process without samples is not taken for a missing profiler. In the answer of `/calls`, `cpu_ns` is the time that a call of a Go function
spent on the CPU, without the time in other spans inside it.

## AI agents

[`obi-mcp`](../cmd/obi-mcp/README.md) is an MCP server that lets an AI agent find
functions, add expiring spans, and analyze the resulting traces through this API. It
can also preview and apply actions when they are enabled. With `-include-values`, its
`analyze_functions` tool names a slow argument value by the same rule as the web page.

## Reload and limits

When OBI is started with a configuration file, it polls that path and reconciles
changes to `dynamic_instrumentation.rules`. Replacing the file atomically or
updating a ConfigMap symlink works. Invalid updates preserve the previous rules.
Symbol resolution and attachment failures are logged with the rule ID, PID,
function pattern or symbol, and error. Other valid probes remain attached.
The GET probes endpoint lists successful attachments only.
API rules survive file reloads. Other configuration changes, including listener
and cache settings, take effect at startup only. Configuration read from standard
input has no file to watch.

| Option | Default | Meaning |
| --- | --- | --- |
| `watch_interval` | `1s` | Configuration polling interval. |
| `request_timeout` | `10s` | Maximum wait for asynchronous discovery in an API response. |
| `ttl` | `5m` | Expiry of incomplete span pairs and inherited goroutine context, not attached probes. |
| `interpreter_agents` | `false` | Lets OBI load an agent into [Python, Ruby](#python-and-ruby-functions-and-values), and [.NET](#net-methods-and-values) processes. |
| `max_probes` | `1024` | Maximum concurrently managed PID/function probes. |
| `symbol_cache_entries` | `32` | Maximum executable identities in each tracer's LRU. |
| `symbol_cache_bytes` | `67108864` | Total estimated symbol storage per tracer's LRU. |
| `max_cached_binary_bytes` | `8388608` | Maximum estimated symbol storage for one executable. |

Cache identity includes device, inode, size, and modification time. The per-binary
limit measures symbol storage, not the executable's file size. Executables over
the limit are parsed for each request and are not retained. Setting any cache
limit to zero disables caching. Symbol listing reuses a registered tracer's cache;
processes without a tracer share a separate LRU with the same configured limits.
Removing probes releases their links, decoding
metadata, and reusable BPF specification slots. Process exit removes its probes.

Internal metrics expose `obi.dynamic.probes` (Prometheus: `obi_dynamic_probes`),
with `service.name`, `service.namespace`, `process.pid`, and `code.function.name`.
Each active PID/function contributes one; detached probes disappear.

`obi.dynamic.function.invocations` (Prometheus:
`obi_dynamic_function_invocations_total`) counts entry probe hits for each live
attachment. It starts at zero, counts calls before they return, and excludes
return-probe hits. Counting happens in BPF before event-buffer submission and
span filtering, so sampling, duplicate-span suppression, dropped events, and
unfinished calls do not hide probe activity. For paired USDT probes it counts
the start probe, before argument matching. These are raw probe hits: Go stack
growth can retry a function entry, so the count can exceed logical calls.

The counter carries `process.pid` (the PID visible to OBI), `code.function.name`,
`service.name`, `service.namespace`, `service.instance.id`,
`telemetry.sdk.language`, `host.name`, and available container and Kubernetes
metadata, including pod name/UID, namespace, node, cluster, and workload owners.
It uses the same Kubernetes fields as `target_info`. Metadata is read at
collection time, so late Kubernetes decoration and SDK service names appear
without another function call. Prometheus replaces dots in label names with
underscores. `obi.dynamic.probe.id` identifies the attachment within the OBI
instance; each glob match has its own counter and reattachment gets a new ID.
Address-based probes use their hexadecimal offset as `code.function.name`.

API deletion, config reconciliation, TTL expiry, process exit, and shutdown
remove the BPF counter and the exporter-held metadata. The series disappears
from subsequent collections; data already stored in a backend remains there.

Enable the Prometheus internal exporter, for example:

```yaml
internal_metrics:
  exporter: prometheus
  prometheus:
    port: 6060
    path: /metrics
```

For OTLP use `internal_metrics.exporter: otel` and configure
`otel_metrics_export.endpoint`. OTLP honors the exporter's cumulative or delta
temporality. To inspect hit rates in Prometheus:

```promql
sum by (process_pid, code_function_name, service_name, k8s_pod_name) (
  rate(obi_dynamic_function_invocations_total[1m])
)
```

## Go spans and values

Go entry and return-site uprobes pair by goroutine, so scheduling onto another
OS thread does not split a call. Nested and recursive dynamic calls form a span
stack. OBI's shared Go trace map supplies the current automatic server span.
Read-only probes on the standard Go OpenTelemetry SDK's `tracer.Start` return
and `recordingSpan.End` track SDK span context for scoped calls on that goroutine.
An SDK-instrumented application can therefore receive additional OBI spans even
when its existing spans are already exported by its SDK.

Dynamic probe spans bypass the duplicate-trace suppression controlled by
`discovery.exclude_otel_instrumented_services`. OBI continues suppressing
protocol spans for SDK-instrumented services, which can still appear in the
`obi.avoided.services` metric. Explicit trace filters, service export settings,
and sampling still apply.

OBI also reads `service.name` and `service.namespace` from the standard Go SDK's
TracerProvider resource when the application starts an SDK span. This works when
the provider was created before OBI attached, and with stripped Go executables.
The learned identity replaces inferred executable/Kubernetes names in OBI
telemetry and the dynamic-probe API; explicit OBI service settings take precedence.
The first observed SDK identity is used for the process, including applications
with multiple providers. Until an SDK span starts, OBI uses its existing metadata.
This metadata discovery also works without dynamic instrumentation enabled.
Resource scanning is limited to 128 attributes and 255 bytes per service string.

When a Go function launches a goroutine, OBI snapshots its active dynamic span or
SDK/server context at creation. Dynamic calls in the child inherit that parent,
even if the creating function returns before the child runs. Nested goroutine
creation preserves this ancestry. A newer SDK span activated in the child takes
precedence. Inherited context is bounded to 30,000 goroutines, expires after
`ttl`, and is cleared when the goroutine exits or is reused.

For supported standard Go SDKs, spans started inside a dynamic call can also
become children of that dynamic span: `SDK server → dynamic span → SDK client`.
OBI uses `bpf_probe_write_user` at `tracer.newRecordingSpan` return to update the
new span's private parent ID before span processors run. It does not overwrite
the caller's shared `context.Context`. The SDK exports its own child span;
OBI's duplicate protocol spans remain suppressed after SDK export detection.
The application must create SDK client spans and pass the server context, for
example with `otelhttp.NewTransport` and `http.NewRequestWithContext`.

Parent rewriting requires `CAP_SYS_ADMIN`, a kernel permitting
`bpf_probe_write_user`, and validated module checksums and field offsets.
Currently reviewed SDK and trace module versions are 1.43.0 and 1.46.0 on
amd64/arm64; replaced, unversioned, and unreviewed modules are skipped.
Without write support, dynamic spans still inherit SDK parents, but SDK children
retain their original parents. Explicit new roots, remote or unrelated parents,
and children of a newer SDK span are preserved. The SDK sampler and the context
argument passed to processors still see the original parent context.

Context handed to an already-running worker goroutine without an observable
activation, non-recording SDK spans, custom SDK implementations, and spans ended
out of nesting order can lack an accurate parent. When no parent context is
available, OBI creates a root trace for the dynamic call.

A C, C++, or Rust function that handles a whole connection starts before OBI knows the request.
Its span moves into the trace of the first request that the thread reads, once another dynamic
span starts or ends inside that request. Without such a span it keeps a trace of its own, as
does a function that returns before the request is read.

For Go register-ABI functions, OBI attempts automatic scalar and string capture
from DWARF signatures, or retained runtime method metadata in stripped binaries.
Attributes are named `arg0`, `arg1`, and `return0`, `return1`, etc. Values are
encoded as strings. Capture is bounded to 12 inputs and 12 results, and strings
are truncated to 127 bytes. Empty strings are supported. Supported pointer
receiver metadata can also expose exported scalar/string fields of struct
arguments. Capture can include sensitive application data; scope rules accordingly.

Floating-point registers, stack-spilled arguments, unsupported composite
signatures, generic ABI dictionary parameters, and signatures removed by stripping
are not reliably available from these probes. Unsupported signatures retain timing
instrumentation without automatic values. Panics, tail calls without a return
site, and lost ring-buffer events can prevent a pair from completing; stale starts
expire after `ttl`. `function_noret` emits an entry-only, zero-duration span instead.

The POC's USDT targets also remain available: `usdt_noret: "provider:event"` emits
a marker, and `usdt_span: "provider:operation"` pairs `operation_start` and
`operation_end` using their first integer argument as the correlation key. Explicit
`attrs` and USDT string `match` filters use the original POC schema.

Native/Go dynamic attachments require Linux amd64 or arm64 and attach-cookie support
(normally kernel 5.15 or newer). An unsupported kernel reports an attachment error;
OBI's existing instrumentation retains its original kernel requirements.

## C, C++, and Rust values

Spans carry the arguments and results as `arg0`, `return0`, and so on, like those of Go, when the
executable or its [separate debug file](#api) has debug information (`-g`, or `debug = true` in the
Cargo profile). Without it, or with more than 128 MB of it, spans show only the timing. Values can
include sensitive application data, so scope rules accordingly.

| Recorded | Not recorded |
| --- | --- |
| Integers, booleans, and C and C++ enums, as numbers | Floating-point numbers |
| `const char*`, up to the first NUL | `char*` arguments that are not const, which are often buffers to fill |
| `std::string` and `std::string_view` of libstdc++ | Strings of libc++ |
| `&str`, `String`, and `&String` | `Option`, `Result`, `char`, and enums of Rust, and a returned `String` |
| | Other pointers, structs, and objects |

Strings are cut after 127 bytes. A C++ function that returns a `std::string` has no `return0` on
arm64. Values are also missing when they are passed on the stack, when they follow a small struct,
and when the compiler changed how the function receives its arguments. The names of such functions
often end in `.constprop.0` or `.isra.0`.

The live test needs root, and the compilers of the languages to test:

```sh
sudo go test -tags privileged_tests -run '^TestNativeDynamicSpanValues$' ./pkg/internal/ebpf/generictracer
```

## Java methods and values

Enable `javaagent.enabled` and `dynamic_instrumentation` at OBI startup. OBI loads
its Java agent into matching JVMs and uses the same rule, symbols, probes, DELETE,
and file-reload APIs as native/Go instrumentation:

```yaml
javaagent:
  enabled: true
dynamic_instrumentation:
  enabled: true
  listen_address: 0.0.0.0:8089
  rules:
    - service:
        - open_ports: "8080"
          languages: [java]
      spans:
        - name: checkout
          on:
            function_span: "com.example.CheckoutService.*Order"
```

Java symbols use `fully.qualified.Class.method`, including `$` for nested classes.
An attachment covers all overloads of that method name and all loaded definitions
of that class. Each PID/method has one probe entry and invocation counter. The
symbols endpoint lists loaded, modifiable methods; class-load notifications cause
rules to be reconciled as more methods become available. Constructors, native,
abstract, synthetic and lambda methods, JDK classes, and instrumentation libraries
are excluded. Java supports `function_span`; native offsets, USDT targets and
`function_noret` are not Java method targets.

Match the fully qualified method name without parameter types or a JVM descriptor.
For example, these patterns select methods in `com.example.CheckoutService`:

| `function_span` | Matches |
| --- | --- |
| `com.example.CheckoutService.placeOrder` | All `placeOrder` overloads, such as `placeOrder(String)` and `placeOrder(long)`. |
| `com.example.CheckoutService.*Order` | Methods ending in `Order`, such as `placeOrder` and `cancelOrder`. |
| `com.example.CheckoutService.{placeOrder,cancelOrder}` | Both named methods, including their overloads. |
| `com.example.CheckoutService$Worker.run` | The `run` method of the nested `Worker` class. |

To attach an exact method through the API:

```sh
curl -X PUT http://127.0.0.1:8089/v1/dynamic-instrumentation/rules/java-checkout \
  -H 'Content-Type: application/json' \
  -d '{
    "service": [{"open_ports": "8080", "languages": ["java"]}],
    "spans": [{"name": "place-order", "on": {"function_span": "com.example.CheckoutService.placeOrder"}}]
  }'
```

Use the symbols endpoint with the same service criteria to find the actual names
available in your JVM before creating a rule.

Byte Buddy advice runs on entry and on normal or exceptional exit. Java invocation
IDs pair events across virtual-thread carrier changes. Arguments become `arg0`,
`arg1`, etc., and a normal non-void result becomes `return0`. Each value is converted
synchronously using `toString()`; primitives are boxed, null becomes `"null"`, and
throwing conversions become `"<toString failed>"`. Capture is limited to 12
arguments and 127 UTF-8 bytes per value. Calls made by these conversions do not
create recursive dynamic spans. Exceptions produce `exception.message`; the
original exception continues to the caller. Value capture can add overhead and
expose application data, so select methods accordingly.

With an active OpenTelemetry Java SDK or Java-agent span, advice installs a
non-recording span context for the duration of the method. SDK children then
inherit that context: `SDK server → OBI custom method → SDK client`. Exit restores
the previous scope, including when the method throws. OBI exports the custom span
through its existing trace pipeline; the Java SDK exports its own spans. Existing
duplicate-protocol-span suppression continues to apply, while custom spans pass
through. Sampling and explicit user filters still apply. Work scheduled
asynchronously needs the application's or Java agent's normal context propagation;
explicit SDK parents and new roots retain their SDK semantics.

When no SDK context is active, OBI can supply its current server context through
the ioctl buffer. That fallback requires `CAP_SYS_ADMIN` and a kernel permitting
`bpf_probe_write_user`. SDK parenting itself uses Java context scopes and does not
require this helper. If no parent can be obtained, the custom call starts a trace.
Java method instrumentation does not require uprobe attach-cookie support.

The Java agent sends entry, exit and readiness events through ioctl operations
8, 9 and 10. A private loopback control socket carries method lists and
retransformation requests. OBI joins the target network namespace when necessary;
the endpoint and capability token are learned from the kernel event. This does
not change the externally accessible, unauthenticated OBI HTTP API. A new OBI
control session clears stale Java probe registrations before attaching new ones.
If starting the Java agent manually, pass `dynamicInstrumentation=true` in its
agent options. A JVM already running an older OBI agent needs the updated agent.

The method catalog uses a bounded LRU with the existing `symbol_cache_entries`,
`symbol_cache_bytes`, and `max_cached_binary_bytes` options, applied per JVM
catalog. Oversized catalogs are read again instead of retained. One response is
limited to 100,000 method names and 64 MiB of name data. The Java BPF registration
map currently permits 256 method probes, sharing the invocation-counter map with
native/Go probes. Successful deletion removes advice registrations, decoding
metadata and metric series. Calls already executing retain their scope until exit.

For Java regression tests, run `make java-test`. Set
`OBI_TEST_OTEL_AGENT_JAR=/path/to/opentelemetry-javaagent.jar` to additionally run
the Java-agent context test. The live BPF regression requires the normal OBI kernel
permissions, a JDK, and the rebuilt agent:

```sh
OBI_JAVA_AGENT_JAR="$PWD/pkg/internal/java/build/obi-java-agent.jar" \
  go test -tags jvm_live -run '^TestJavaDynamicSpansLive$' -timeout 2m \
  ./pkg/internal/ebpf/generictracer
```

## Node.js functions and values

Enable `nodejs.enabled` and `dynamic_instrumentation` at OBI startup. Node.js 14
or newer is required. OBI injects its Node agent through the existing inspector
injection path. The same service selectors, glob matching, symbols API, probe
listing, deletion, configuration reload, and invocation metrics apply to Node:

```yaml
nodejs:
  enabled: true
dynamic_instrumentation:
  enabled: true
  listen_address: 0.0.0.0:8089
  rules:
    - service:
        - open_ports: "3000"
      spans:
        - name: checkout.place_order
          on:
            function_span: "*/checkout.cjs:exports.placeOrder"
        - name: checkout.worker
          on:
            function_span: "*/checkout.cjs:exports.Worker.prototype.*"
```

The symbol name is the loaded CommonJS module's absolute filename, `:exports`,
and its exported property path. These matchers apply to an application that
exports `placeOrder` and a `Worker` class:

| Pattern | Matches |
| --- | --- |
| `/app/checkout.cjs:exports.placeOrder` | One exported function. |
| `*/checkout.cjs:exports.*Order` | Exported functions ending in `Order`. |
| `*/checkout.cjs:exports.{placeOrder,cancelOrder}` | Either named export. |
| `*/checkout.cjs:exports.Worker.prototype.run` | An exported class's instance method. |
| `*/handler.cjs:exports` | A function assigned directly to `module.exports`. |

Use `/v1/dynamic-instrumentation/symbols` to discover the exact available names.
Patterns expand in OBI against the agent's catalog. New modules appear on the
next catalog refresh, and matching rules reconcile without restarting Node or
OBI. Node targets support `function_span`.

The agent wraps writable or configurable exported functions and methods,
including modules loaded before injection. Calls must go through the wrapped
export or method. Local functions, native ESM exports, generators, constructors,
accessors, application-created proxies, and references copied before attachment
are not instrumented. Frozen export properties are omitted from the catalog.
A local `function work() { ... }` must be exported and called through that export
to be a target. The agent does not rewrite loaded JavaScript source. Worker-thread
isolates are not covered by the main-thread agent.

Synchronous calls retain their result, receiver and thrown error. Native promises
remain asynchronous, and their spans end when they resolve or reject. The wrapper
returns a chained promise; promise object identity changes. Callback-style
functions that return immediately have spans covering the synchronous call only.
Thenables other than native promises are treated as synchronous return values.

Arguments `arg0` through `arg11`, `return0`, and `exception.message` are recorded
as strings using JavaScript conversion, with 127-byte UTF-8 limits. Failed
conversions are omitted. Attribute payloads have a combined 1900-byte limit;
trailing arguments are removed when necessary. Conversion can execute an
application's `toString` method. Explicit string `attrs` can rename argument
slots using the existing dynamic probe schema.

AsyncLocalStorage isolates concurrent calls and maintains nested dynamic scopes
across promises and callbacks. Without an SDK, BPF captures the OBI request
context at entry and parents automatic clients under the active dynamic call:
`OBI server → dynamic outer → dynamic inner → OBI client`. The server's own
tracking state is preserved.

With an active span from the OpenTelemetry Node.js SDK, the wrapper makes a
non-recording span with the dynamic span's context current while the function
runs. SDK-created spans then form `SDK server → dynamic span → SDK client`.
This also works when the SDK registers after OBI injection. The SDK must have
working context propagation and create its client spans. Explicit alternative
parents and root contexts remain under application control. OBI exports the
dynamic span; the SDK exports its own children. Dynamic spans bypass avoided
service suppression, while OBI's duplicate protocol spans retain the existing
suppression behavior. No SDK provider is replaced, and `nodejs.manual_spans` is
not required for dynamic probes.

The injected agent opens a private loopback control socket. It announces its
port, random token, and catalog revision through the existing `uv_fs_access`
side channel. OBI connects in the target network namespace to send concrete
function names and attachment cookies. Attachment errors are returned through
the API; `attached` means the export or method was successfully wrapped. The
inspector is not reopened for subsequent probe changes. A new OBI control session
removes stale registrations left by the previous OBI instance.

Node span entry, completion and async-context switches also use `uv_fs_access`;
there is no native addon dependency or `bpf_probe_write_user` requirement. Dynamic
Node probes do not require attach-cookie support. BPF keeps up to 256 registered
Node probes and 4096 in-flight invocations. An invocation evicted under load may
lose its span or parent context; invocation counters still count entry events.
The catalog scans at most 20,000 objects to five property levels, with at most
100,000 names and 64 MiB of symbol-name data. OBI caches catalogs using the
configured symbol-cache limits and invalidates them when the catalog changes.

Run `make test-nodejs` for agent and SDK regressions. The privileged BPF test
starts an isolated Node HTTP application and verifies parentage, values,
invocation counters, and removal:

```sh
OBI_NODE_AGENT_DIR="$PWD/pkg/internal/nodejs" \
  go test -tags node_live -run '^TestNodeDynamicSpansLive$' -timeout 2m \
  ./pkg/internal/ebpf/generictracer
```

## Python and Ruby functions and values

OBI loads an agent into a Python or Ruby process the first time that you list its functions, or
that a rule selects it. This has its own switch, because OBI stops a thread of the process with
`ptrace` for a moment to do so:

```yaml
dynamic_instrumentation:
  listen_address: 127.0.0.1:8089
  interpreter_agents: true
  rules:
    - service:
        - open_ports: "8000"
      spans:
        - name: checkout
          on:
            function_span: "shop.cart.*"
```

It requires CPython 3.8 or CRuby 3.0 or newer, amd64, and `CAP_SYS_PTRACE`. The agent listens on a
Unix socket in the network namespace of the process, and stays there until the process exits. Each
process of a preforking server, such as Gunicorn or Puma, has its own agent.

| Pattern | Matches |
| --- | --- |
| `shop.cart.total` | A function of the Python module `shop.cart`. |
| `shop.cart.Cart.total` | A method of a Python class. |
| `__main__.*` | Functions of the Python script that was started. |
| `Shop::Cart#total` | An instance method in Ruby. |
| `Shop::Cart.create` | A method of the Ruby class or module itself. |

The standard library, functions written in C, and Python generators are excluded. A Python span
covers the function below its decorators, and a span of a coroutine lasts until it finishes. New
modules appear within a few seconds. Spans support `function_span`.

Arguments are `arg0` to `arg11` in the order of the parameters, then come `return0` and
`exception.message`. `self` is `arg0` in Python and is left out in Ruby. Ruby omits a default that
the caller did not pass. Values are limited to 127 bytes, and all values of a call to 1900 bytes.
To avoid side effects, the agent does not call methods such as `__repr__` or `inspect`. It
shows lists, dictionaries, and the fields of objects up to two levels deep, such as
`Order(id=7, code='FROG20')`. This can expose application data.

Spans join the trace of the request that OBI observed, and requests that the function sends become
their children. With an active span of the OpenTelemetry SDK, that span is the parent, and SDK
spans that start inside the function are children of the dynamic span. Some limits apply:

- For asyncio, OBI [links tasks to requests](python-asyncio-context-propagation.md) with symbols of
  the interpreter. Images without them, such as `python:3.12-slim`, start a new trace for the outermost
  dynamic call. The calls inside it are still linked.
- With gevent, eventlet, or a Ruby fiber scheduler, many requests share a thread. The dynamic calls of
  one request are linked to each other, but outgoing requests are not linked to them, and OBI can
  assign the outermost call to another request of the same thread.

A recorded call takes about 15 microseconds longer, so do not select functions that run in tight
loops. When OBI exits without cleaning up, the agent stops recording after 30 seconds.

The agent reports calls with an ioctl on file descriptor 0 that no driver handles, like the one
for Java. BPF shares its limits with Node: up to 256 functions and 4096 calls at a time.

The tests need root, and Python or Ruby. `OBI_TEST_INTERPRETERS` can list more interpreters,
separated by colons:

```sh
sudo go test ./pkg/internal/interpreter
```

## .NET methods and values

OBI loads an agent into a .NET process the first time that you list its methods, or that a rule
selects it, when `interpreter_agents: true` is set:

```yaml
dynamic_instrumentation:
  listen_address: 127.0.0.1:8089
  interpreter_agents: true
  rules:
    - service:
        - open_ports: "8080"
      spans:
        - name: checkout
          on:
            function_span: "Shop.Checkout.*"
```

It requires .NET 8 or newer on amd64 or arm64. OBI asks the runtime to load the agent through its
[diagnostic port](https://learn.microsoft.com/dotnet/core/diagnostics/diagnostic-port), copies the
agent to the temporary directory of the process, and leaves it there. The agent attaches as a
profiler, because the runtime lets only a profiler replace the code of a method. It cannot be
loaded when:

- another profiler is active, such as the automatic instrumentation of OpenTelemetry or an APM agent;
- `DOTNET_EnableDiagnostics=0` turned the diagnostic port off;
- the temporary directory is read-only;
- the application was trimmed or compiled ahead of time (Native AOT).

| Pattern | Matches |
| --- | --- |
| `Shop.Checkout.Total` | All overloads of a method. |
| `Shop.Cart+Line.Total` | A method of a nested class. |
| `Shop.Repository.Find` | A method of the generic class `Repository<T>`. |
| `Program.Total` | A local function of the top-level statements. |

Constructors, iterators, lambdas, methods that the compiler generated, and assemblies whose names
start with `System`, `Microsoft`, or `OpenTelemetry` are excluded. So are methods that use the
runtime's own async support instead of the compiler's. A method that ends with an explicit tail call,
which F# emits, is listed but cannot be attached. Spans support `function_span`.

A method that already runs, such as an endless loop, can contain a copy of a small method. That copy
stays as it is until the running method is called again.

Arguments are `arg0` to `arg11` without `this`, then come `return0` and `exception.message`. The span
of a method that returns a task lasts until the task ends, and `return0` is its value. The same limits
apply as for Python. The agent does not call `ToString` of the application. It shows
arrays, the collections of .NET, and the fields of objects, such as `Order(Id=7, Code='FROG20')`.
This can expose application data.

The spans of an ASP.NET Core request join its trace, on whichever thread it continues, and requests
that a method sends become its children. HTTP/2 requests share a connection, so their methods start a
new trace, like background work does. With a recorded `Activity` of the OpenTelemetry SDK, that
activity is the parent, and activities that start inside the method are children of the dynamic span.

In a loop, the agent took 2 to 5 microseconds for a recorded call, without the time of the eBPF
program. A method that had a span or an action is not inlined again until the process restarts.

When OBI restarts, the agent moves to the new OBI. A process keeps the version of the agent that it
loaded first.

The source is in `pkg/internal/dotnet/agent`. After changing it, run `make dotnet-agent-build`, which
requires the .NET SDK, clang, and lld, and commit the files in `pkg/internal/dotnet/embedded`. The
tests need root and the .NET SDK:

```sh
sudo go test -run Dotnet ./pkg/internal/interpreter
```
