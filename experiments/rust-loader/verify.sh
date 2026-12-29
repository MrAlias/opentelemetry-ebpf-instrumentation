#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Boots a kernel twice, once per agent, and compares the spans they report.
# MODE=inject compares the trace context they add to an outgoing call instead,
# and MODE=load prints what each agent costs.
# usage: verify.sh <vmlinuz> [output directory]
# Needs qemu-system-x86_64, a static busybox, cpio, gcc, cargo and go, and the
# objects from `make generate BPF_TARGETS=amd64`. ARCH=arm64 needs the arm64 ones
# of each, a cross compiler, and BUSYBOX set to an arm64 busybox. GO_LOG=<go.log of
# another run> compares with that run instead of booting the Go agent.

set -euo pipefail

kernel=$(realpath "$1")
out=${2:-$(mktemp -d)}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$out"/{go,rust}/obi "$out/rust/obi/objects"

case ${ARCH:-amd64} in
amd64)
    objects=x86 triple=x86_64-unknown-linux-gnu loader=/lib64/ld-linux-x86-64.so.2
    cc=gcc console=ttyS0
    qemu=(qemu-system-x86_64 -cpu max)
    ;;
arm64)
    objects=arm64 triple=aarch64-unknown-linux-gnu loader=/usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1
    cc=aarch64-linux-gnu-gcc console=ttyAMA0
    # Emulating the pointer authentication of newer models is very slow.
    qemu=(qemu-system-aarch64 -machine virt -cpu cortex-a72)
    export GOARCH=arm64 CC_aarch64_unknown_linux_gnu=$cc
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=$cc
    ;;
esac

cargo build --release --target "$triple" --manifest-path "$here/Cargo.toml"
export CGO_ENABLED=0
go build -C "$repo" -ldflags="-s -w" -o "$out/go/obi/obi" ./cmd/obi
go build -C "$here/testdata" -o "$out/goserver" goserver.go
"$cc" -static -O2 -o "$out/server" "$here/testdata/server.c"
"$cc" -static -O2 -o "$out/hop" "$here/testdata/hop.c"

binary=$here/target/$triple/release/obi-rust-loader
cp "$binary" "$out/rust/obi/"
readelf -d "$binary" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | while read -r library; do
    cp -L "$("$cc" -print-file-name="$library")" "$out/rust/obi/"
done
cp -L "$loader" "$out/rust/obi/ld.so"

# Every object the agent ships; the other generated ones hold types or tests.
while read -r object; do
    name=${object#"$repo"/pkg/}
    name=${name#internal/}
    name=${name#ebpf/}
    name=${name%_"$objects"_bpfel.o}
    name=${name//\//-}
    cp "$object" "$out/rust/obi/objects/${name%-bpf}.o"
done < <(find "$repo/pkg" -name "*_${objects}_bpfel.o" ! -path '*/pkg/ebpf/common/*' ! -name 'bpfh2mutationprobe*')

boot() {
    local root=$out/$1
    mkdir -p "$root"/{bin,proc,sys,dev,tmp}
    cp "${BUSYBOX:-$(command -v busybox)}" "$root/bin/busybox"
    cp "$out/goserver" "$out/server" "$out/hop" "$root/obi/"
    install -m 755 "$here/testdata/guest-init.sh" "$root/init"
    (cd "$root" && find . | cpio -o -H newc --quiet) >"$root.img"
    timeout 400 "${qemu[@]}" -accel "${ACCEL:-tcg,thread=multi}" -smp 2 -m 4096 \
        -nographic -no-reboot -kernel "$kernel" -initrd "$root.img" \
        -append "console=$console quiet panic=-1 rdinit=/init obi.mode=${MODE:-replay}" >"$root.log" 2>&1
}

if [ "${MODE:-}" = load ]; then
    # One at a time, so that they do not compete for the host's CPUs.
    for agent in go rust; do
        boot "$agent"
        echo "== $agent"
        grep -aE '^(FAILED|LOAD |CPU|MEMORY|SPANS)' "$out/$agent.log" | tr -d '\r'
    done
    exit
fi

if [ -n "${GO_LOG:-}" ]; then
    cp "$GO_LOG" "$out/go.log"
else
    boot go &
    go_vm=$!
fi
boot rust &
rust_vm=$!
if [ -n "${go_vm:-}" ]; then wait "$go_vm"; fi
wait "$rust_vm"

echo "logs: $out/go.log $out/rust.log"
grep -aE '^(KERNEL|LOADED|SKIPPED|FAILED|TOTAL|READY)' "$out/rust.log" | tr -d '\r'
if grep -aq '^FAILED' "$out"/{go,rust}.log; then exit 1; fi
python3 "$here/testdata/compare.py" "$out/go.log" "$out/rust.log"
