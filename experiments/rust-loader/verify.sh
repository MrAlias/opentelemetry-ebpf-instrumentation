#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Boots a kernel twice, once per agent, and compares the spans they report.
# usage: verify.sh <vmlinuz> [output directory]
# Needs qemu-system-x86_64, a static busybox, cpio, gcc, cargo and go, and the
# objects from `make generate BPF_TARGETS=amd64`.

set -euo pipefail

kernel=$(realpath "$1")
out=${2:-$(mktemp -d)}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$out"/{go,rust}/obi "$out/rust/obi/objects"

cargo build --release --manifest-path "$here/Cargo.toml"
export CGO_ENABLED=0
go build -C "$repo" -ldflags="-s -w" -o "$out/go/obi/obi" ./cmd/obi
go build -C "$here/testdata" -o "$out/goserver" goserver.go
gcc -static -O2 -o "$out/server" "$here/testdata/server.c"

binary=$here/target/release/obi-rust-loader
cp "$binary" "$out/rust/obi/"
ldd "$binary" | awk '$3 ~ /^\// {print $3}' | xargs -I{} cp -L {} "$out/rust/obi/"
cp -L /lib64/ld-linux-x86-64.so.2 "$out/rust/obi/ld.so"

# Every object the agent ships; the other generated ones hold types or tests.
while read -r object; do
    name=${object#"$repo"/pkg/}
    name=${name#internal/}
    name=${name#ebpf/}
    name=${name%_x86_bpfel.o}
    name=${name//\//-}
    cp "$object" "$out/rust/obi/objects/${name%-bpf}.o"
done < <(find "$repo/pkg" -name '*_x86_bpfel.o' ! -path '*/pkg/ebpf/common/*' ! -name 'bpfh2mutationprobe*')

boot() {
    local root=$out/$1
    mkdir -p "$root"/{bin,proc,sys,dev,tmp}
    cp "$(command -v busybox)" "$root/bin/busybox"
    cp "$out/goserver" "$out/server" "$root/obi/"
    install -m 755 "$here/testdata/guest-init.sh" "$root/init"
    (cd "$root" && find . | cpio -o -H newc --quiet) >"$root.img"
    timeout 280 qemu-system-x86_64 -accel "${ACCEL:-tcg,thread=multi}" -cpu max -smp 2 -m 4096 \
        -nographic -no-reboot -kernel "$kernel" -initrd "$root.img" \
        -append "console=ttyS0 quiet panic=-1 rdinit=/init" >"$root.log" 2>&1
}

boot go &
go_vm=$!
boot rust &
rust_vm=$!
wait "$go_vm"
wait "$rust_vm"

echo "logs: $out/go.log $out/rust.log"
grep -aE '^(KERNEL|LOADED|FAILED|TOTAL|READY)' "$out/rust.log" | tr -d '\r'
if grep -aq '^FAILED' "$out"/{go,rust}.log; then exit 1; fi
python3 "$here/testdata/compare.py" "$out/go.log" "$out/rust.log"
