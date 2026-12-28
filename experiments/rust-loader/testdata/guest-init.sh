#!/bin/busybox sh
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Pid 1 of the test VM: runs one agent, sends the same requests to both servers,
# prints what the agent saw, and powers off.

/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t bpf bpf /sys/fs/bpf
mount -t tracefs tracefs /sys/kernel/tracing
mount -t cgroup2 cgroup /sys/fs/cgroup
ip link set lo up
cd /obi || poweroff -f

echo "KERNEL $(uname -r)"
./goserver &
go_pid=$!
./server &
c_pid=$!
sleep 1

ready=0
if [ -x ./obi ]; then
    export OTEL_EBPF_OPEN_PORT=18080,18081 OTEL_EBPF_TRACE_PRINTER=json
    # Only debug logs say when an executable's probes are attached.
    export OTEL_EBPF_LOG_LEVEL=DEBUG
    ./obi >/agent.log 2>&1 &
    is_ready() { [ "$(grep -c 'new executable for discovered process' /agent.log)" -eq 2 ]; }
else
    run="./ld.so --library-path /obi ./obi-rust-loader"
    $run load objects/*.o >/load.log 2>&1
    grep -aE '^(LOADED|FAILED|TOTAL|libbpf: .*failed)' /load.log
    # shellcheck disable=SC2086
    $run trace objects/generictracer.o objects/gotracer.o $go_pid $c_pid >/agent.log 2>&1 &
    is_ready() { grep -q '^READY' /agent.log; }
fi

for _ in $(seq 120); do
    if is_ready; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ] || echo "FAILED agent did not become ready"
sleep 8

./goserver http://127.0.0.1:18080
./goserver http://127.0.0.1:18081
sleep 5
cat /agent.log
poweroff -f
