# Rust loader proof

This experiment tests whether a rewrite of OBI in Rust can keep the existing eBPF C code.
If it could not, a rewrite would also have to redo about 44,000 lines of C that are tuned to pass the kernel verifier.

It is not part of the OBI build and changes nothing that OBI ships.

## Result

A Rust agent of about 1,500 lines loads the eBPF objects that `make generate` produces, with no change to the C source, and reports the same requests as the Go agent.
The objects were built by clang 18.

| Kernel | Objects loaded | Requests compared with the Go agent |
| --- | --- | --- |
| Ubuntu 6.8, amd64 | 13 of 13 | 14 of 14 the same |
| Ubuntu 5.15, amd64 | 13 of 13 | 14 of 14 the same |
| Amazon Linux 5.10, amd64 | 12 of 12, without the one that the Go agent also skips below 5.11 | 14 of 14 the same |
| Ubuntu 6.8, arm64 | 13 of 13 | 14 of 14 the same, against the Go agent on amd64: it did not finish starting in the emulated arm64 machine |

The agent traces a Go server through uprobes and a C server through kernel probes.
The compared fields are kind, method, path, status, peer, host, port, request size, response size, whether the span has a parent, and whether it joined the trace that the client sent.
Durations and generated IDs differ between any two runs, so they are not compared.

It also adds trace context to outgoing calls of a C program (6.8, amd64): 3 of 3 calls arrive with the ID of the client span that the agent reports, as with the Go agent.

## Cost

30,000 requests to the C server on the emulated 6.8 machine, two CPUs, one run each:

| | No agent | Go agent | Rust agent |
| --- | --- | --- | --- |
| Time per request | 0.21 ms | 0.60 ms | 0.48 ms |
| Agent CPU time | | 10.2 s | 1.7 s |
| Agent memory, idle | | 150 MB | 32 MB |

Read the Rust column as a lower bound.
That agent has no discovery, metadata, configuration or exporters, and emulation distorts absolute times.
The eBPF programs run in the kernel and cost the same with either agent.

## Differences from cilium/ebpf

The agent uses [libbpf-rs](https://github.com/libbpf/libbpf-rs), which wraps libbpf.
libbpf is stricter than the Go library that OBI uses, so the loader changes some things in memory before loading:

| OBI relies on | What the Rust loader does |
| --- | --- |
| `OBI_PIN_INTERNAL`, a pinning mode that libbpf rejects | Clears it in the BTF and shares those maps by name |
| Section names `socket/...`, `tc_ingress` and `tc_egress` | Sets the program type explicitly |
| Three flow maps with no size in the C source | Sets the size, as the Go agent does |
| Swapping programs for legacy versions or stubs below 5.17 | Swaps their ELF symbols, skips the unused ones and drops their tail call slots |
| Replacing the compare-and-exchange instruction below 5.12 | Overwrites the same instructions |

## Not proven

- **RHEL 8 (4.18), and 5.8 and 5.9.** The one 5.8 kernel tried has no BTF, so the Go agent refuses it too.
- **Real hardware.** Every run was in an emulated machine.
- **Other protocols and runtimes.** Only HTTP/1 is decoded, and only net/http is instrumented in Go.
- **Log enrichment, and trace context in Go clients, HTTP/2 and TCP options.** The programs load but are not attached.
- **The rest of the agent.** OBI has about 166,000 lines of Go outside its tests.

A Rust agent would not directly replace two things that OBI offers to Go programs: the Collector receiver in `collector/`, which runs inside a Go process, and the public Go packages covered by [VERSIONING.md](../../VERSIONING.md).
OBI is at v1, so removing those packages needs a v2.

## Run it

You need `qemu-system-x86_64`, a static `busybox`, `cpio`, `gcc`, `clang`, `libelf` build tools (`autoconf`, `automake`, `autopoint`, `flex`, `bison`, `gawk`), Go and Rust.

```sh
make generate BPF_TARGETS=amd64
experiments/rust-loader/verify.sh /path/to/vmlinuz
```

The script boots the kernel once for each agent and takes about two minutes without KVM.
Set `ACCEL=kvm` where KVM is available, `MODE=inject` to check the trace context added to calls, or `MODE=load` to measure cost.
The top of the script says what `ARCH=arm64` needs.
