# OBI MCP server

`obi-mcp` lets an AI agent troubleshoot a running service with
[OBI dynamic instrumentation](../../devdocs/dynamic-instrumentation.md). The agent
finds functions, adds temporary spans to them without a restart, and reads the
resulting traces. This is a prototype.

## Run

The server speaks MCP over standard input and output, so the MCP client starts it.
It needs an OBI with `dynamic_instrumentation.listen_address` set, built from a
version that supports expiring rules. The trace tools also need Grafana Tempo.

```sh
go build -o bin/obi-mcp ./cmd/obi-mcp
claude mcp add obi -- "$PWD/bin/obi-mcp" \
  -obi-url http://127.0.0.1:8089 -tempo-url http://127.0.0.1:3200
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-obi-url` | `http://127.0.0.1:8089` | Comma-separated OBI API URLs. |
| `-tempo-url` | none | Tempo query API. Without it the trace tools need an OBI from `install_obi`. |
| `-ui` | none | Serve the [web interface](#web-interface) at this address instead of MCP. |
| `-allow-actions` | `false` | Let the agent change how functions run. See [Actions](#actions). |
| `-include-values` | `false` | Show captured function arguments and results to the agent. |

OBI instances do not forward rules to each other. Outside Kubernetes, list the URL
of every OBI that can run the service. The tools query all of them and report the
ones that do not answer.

To find functions of Python, Ruby, and .NET services, and add spans or actions to them, OBI has to
load an agent into those processes. This needs `dynamic_instrumentation.interpreter_agents: true`.
Pass `-interpreter-agents` to have `install_obi` set it.

## Actions

With `-allow-actions`, the agent can contain a failure while a permanent fix rolls out,
using [OBI actions](../../devdocs/dynamic-instrumentation.md#actions). It can skip a
function, make it fail, or replace its arguments, optionally only for calls whose
arguments match. It depends on the language what is possible, and the agent can look
that up with `describe_function`.

1. `preview_action` counts the calls it would change, without changing any. The agent can
   narrow a preview in place, which starts the count again.
2. `apply_action` makes that exact action live after you [approve](#approval) it. It is
   refused until the preview has matched a call.
3. `remove_instrumentation` restores the original behavior from the next call on.

OBI also needs `dynamic_instrumentation.allow_actions: true`. `install_obi` sets it when
this flag is set. Live actions on Go, C, C++, and Rust services need Linux 6.18 or newer on the node that
runs the service. A preview says when it cannot go live.

### Approval

`apply_action` always asks you first. Your MCP client shows a form that says what
changes, for which calls, in which service, and for how long. Nothing goes live until you
choose "Make this change live". A long change takes more than one form, and that choice is
on the last one. In a terminal, use at least 80 columns so that no line is cut off. The
same applies when the agent wants to extend a live action. The agent cannot see or answer the form, and its other tools cannot change how a
service runs. Undoing an action never needs approval.

The form uses [MCP elicitation](https://modelcontextprotocol.io/specification/latest/client/elicitation),
which Claude Code, VS Code, Cursor, and Codex document. In a client without it, and where
nobody can answer, such as `claude -p`, the agent cannot make an action live. You can
still do that yourself in the [web interface](#web-interface).

This protects the MCP tools, not OBI itself: an agent that can also run commands on your
computer could call the OBI API or the web interface. Do not configure your client to
answer these forms on its own, for example with an `Elicitation` hook in Claude Code.

A live action expires after 30 minutes by default and 240 at most.

## Kubernetes

With `-kubernetes`, the server uses your kubeconfig to find the OBI pod on every node
and reaches its API through the Kubernetes API server, like `kubectl port-forward`.
With `-obi-image`, the agent can also install and remove OBI.

Published OBI images do not have the dynamic instrumentation API yet. Build this
branch and push it to a registry that your cluster can pull from:

```sh
docker build -t registry.example.com/obi:dynamic .
docker push registry.example.com/obi:dynamic
claude mcp add obi -- "$PWD/bin/obi-mcp" -kubernetes \
  -kube-context staging -obi-image registry.example.com/obi:dynamic
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-kubernetes` | `false` | Find OBI in a cluster. Cannot be combined with `-obi-url`. |
| `-kube-context` | current context | Kubeconfig context to use. |
| `-obi-namespace` | `obi-mcp` | Namespace of the OBI pods and of an installation. |
| `-obi-selector` | `app.kubernetes.io/name=obi` | Labels of the OBI pods. |
| `-obi-image` | none | OBI image. Offers the install and uninstall tools. |
| `-profiler-image` | a pinned release | [eBPF profiler](../../devdocs/dynamic-instrumentation.md#cpu-profiles) to run next to OBI. Empty leaves it out. |
| `-interpreter-agents` | `false` | Let an installed OBI load an agent into Python, Ruby, and .NET processes. |
| `-otlp-endpoint` | none | OTLP gRPC endpoint for traces, instead of a temporary Tempo. |

`install_obi` takes the namespaces to observe and creates a namespace with:

- OBI as a privileged DaemonSet on every node, with a cluster role that can read
  pods, services, nodes, and replica sets.
- The OpenTelemetry eBPF profiler as a second privileged container in the same pod. It
  samples every process on the node and sends the samples only to that OBI.
- A temporary Tempo that loses its traces when its pod stops. With `-otlp-endpoint`,
  set `-tempo-url` to read the traces from your own Tempo instead.

`uninstall_obi` removes all of it, which can take a minute or two. Both tools wait for the
result, and `installation_status` can keep waiting when it takes longer. Your kubeconfig
user needs to be able to create those objects, and to use `pods/portforward` in that
namespace. To use an OBI that is already installed, set `-obi-namespace` and `-obi-selector`, and have it listen on port
8089. Its API can listen on `127.0.0.1` only.

## Web interface

With `-ui`, the server shows
[OBI's web interface](../../devdocs/dynamic-instrumentation.md#web-interface) instead of
speaking MCP. You can work by hand on every node from one page, and see or undo what an
agent did:

```sh
bin/obi-mcp -ui 127.0.0.1:8088 -kubernetes -kube-context staging \
  -allow-actions -include-values
```

Then open <http://127.0.0.1:8088>. It also works with `-obi-url`. Without
`-allow-actions` the page cannot change how functions run, and without `-include-values`
it hides captured values. The page has no sign-in and uses your cluster access, so the
address must be on localhost.

## Tools

| Tool | Purpose |
| --- | --- |
| `list_services` | Processes OBI is attached to. |
| `find_functions` | Search the functions of a process. |
| `describe_function` | Arguments and results of a function, and which actions it supports. |
| `instrument` | Add spans to up to 10 functions for at most 60 minutes. |
| `list_instrumentation` | Rules and the state of their probes. |
| `remove_instrumentation` | Remove spans or an action that this server created. |
| `find_traces` | Search recent traces of a service, newest first, or wait for new ones. |
| `get_trace` | Read one trace as a span tree. |
| `analyze_functions` | Duration, self time, and share of the request per function, and the slow argument value with `-include-values`. |

With `-allow-actions`:

| Tool | Purpose |
| --- | --- |
| `preview_action` | Count the calls an action would change, or replace an earlier preview. |
| `apply_action` | Make a previewed action live, or extend a live one, after you approve it. |

On Kubernetes:

| Tool | Purpose |
| --- | --- |
| `installation_status` | The connected cluster and the state of OBI on each node, or wait for a change. |
| `install_obi` | Install OBI for the given namespaces. Needs `-obi-image`. |
| `uninstall_obi` | Remove what `install_obi` created. Needs `-obi-image`. |

The server also sends the agent a recommended workflow and offers a `troubleshoot`
prompt that takes a description of the problem.

## Safety

- Every rule expires inside OBI, so spans stop even when the agent or this server
  disappears. An OBI without expiry support is refused.
- Only exact function names are accepted. A glob cannot attach to more than intended.
- Only rules that this server created can be removed.
- Captured arguments and results are withheld unless `-include-values` is set. Other
  span attributes, including `url.full`, database statements and
  `exception.message`, are always returned and can also hold sensitive data.
- The OBI API has no authentication. Anyone who can reach it can do what this server
  does. Keep it on a trusted network. An OBI that `install_obi` creates only listens
  inside its own pod, so access follows the cluster's `pods/portforward` permission.
- `install_obi` and `uninstall_obi` refuse a namespace or cluster role that this server
  did not create.
