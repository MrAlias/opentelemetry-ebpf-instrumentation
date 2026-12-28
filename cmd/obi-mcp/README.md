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
| `-tempo-url` | none | Tempo query API. Without it the trace tools are not offered. |
| `-include-values` | `false` | Show captured function arguments and results to the agent. |

OBI instances do not forward rules to each other. In a DaemonSet, list the URL of
every node that can run the service. The tools query all of them and report the ones
that do not answer.

## Tools

| Tool | Purpose |
| --- | --- |
| `list_services` | Processes OBI is attached to. |
| `find_functions` | Search the functions of a process. |
| `instrument` | Add spans to up to 10 functions for at most 60 minutes. |
| `list_instrumentation` | Rules and the state of their probes. |
| `remove_instrumentation` | Remove a rule that `instrument` created. |
| `find_traces` | Search recent traces of a service. |
| `get_trace` | Read one trace as a span tree. |
| `analyze_functions` | Duration, self time, and share of the request per function. |

The server also sends the agent a recommended workflow and offers a `troubleshoot`
prompt that takes a description of the problem.

## Safety

- Every rule expires inside OBI, so spans stop even when the agent or this server
  disappears. An OBI without expiry support is refused.
- Only exact function names are accepted. A glob cannot attach to more than intended.
- Only rules that `instrument` created can be removed.
- Captured arguments and results are withheld unless `-include-values` is set. Other
  span attributes, including `url.full`, database statements and
  `exception.message`, are always returned and can also hold sensitive data.
- The OBI API has no authentication. Anyone who can reach it can do what this server
  does. Keep it on a trusted network, for example behind `kubectl port-forward`.
