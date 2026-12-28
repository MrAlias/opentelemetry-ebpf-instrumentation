# Rust loader proof

This experiment tests whether a rewrite of OBI in Rust can keep the existing eBPF C code.
If it could not, a rewrite would also have to redo about 44,000 lines of C that are tuned to pass the kernel verifier.

It is not part of the OBI build and changes nothing that OBI ships.

## Result

On Ubuntu's 6.8 kernel (amd64), with objects built by clang 18, a Rust agent of about 1,100 lines:

- loads all 13 eBPF objects (365 programs) that `make generate` produces, with no change to the C source;
- shares maps between those objects, as the Go agent does;
- traces a Go server through uprobes and a C server through kernel probes;
- reports the same 14 requests as the Go agent, with the same value in all 11 compared fields.

The compared fields are kind, method, path, status, peer, host, port, request size, response size, whether the span has a parent, and whether it joined the trace that the client sent.
Durations and generated IDs differ between any two runs, so they are not compared.

The proof would have failed if an object needed a source change, if the kernel rejected a program from Rust that it accepts from Go, or if any compared field differed.

## Differences from cilium/ebpf

The agent uses [libbpf-rs](https://github.com/libbpf/libbpf-rs), which wraps libbpf.
libbpf is stricter than the Go library that OBI uses, so the loader handles three things before loading:

| OBI relies on | What the Rust loader does |
| --- | --- |
| `OBI_PIN_INTERNAL`, a pinning mode that libbpf rejects | Clears it in the in-memory BTF and shares those maps by name |
| Section names `socket/...`, `tc_ingress` and `tc_egress` | Sets the program type explicitly |
| Three flow maps with no size in the C source | Sets the size, as the Go agent does |

## Not proven

- **Older kernels.** OBI supports 5.8, and 4.18 on RHEL. Below 5.17 the Go agent replaces some programs with stubs before loading. libbpf-rs has no safe call for that.
- **arm64.**
- **Writing to traffic.** The programs that inject trace headers and enrich logs load, but this proof does not attach them.
- **Other protocols and runtimes.** Only HTTP/1 is decoded, and only net/http is instrumented in Go.
- **The rest of the agent.** Discovery, Kubernetes metadata, configuration and exporters are not attempted. OBI has about 166,000 lines of Go outside its tests.
- **Overhead.** Nothing was measured.

A Rust agent would not directly replace two things that OBI offers to Go programs: the Collector receiver in `collector/`, which runs inside a Go process, and the public Go packages covered by [VERSIONING.md](../../VERSIONING.md).

## Run it

You need `qemu-system-x86_64`, a static `busybox`, `cpio`, `gcc`, `clang`, `libelf` build tools (`autoconf`, `automake`, `autopoint`, `flex`, `bison`, `gawk`), Go and Rust.

```sh
make generate BPF_TARGETS=amd64
experiments/rust-loader/verify.sh /path/to/vmlinuz
```

The script boots the kernel once for each agent and takes about two minutes without KVM.
Set `ACCEL=kvm` where KVM is available.
