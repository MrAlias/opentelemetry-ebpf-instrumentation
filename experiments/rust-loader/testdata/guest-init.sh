#!/bin/busybox sh
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# Pid 1 of the test VM: runs one agent, sends the same requests to both servers,
# prints what the agent saw, and powers off. With obi.mode=inject it checks the
# trace context added to a call, with obi.mode=load the cost of many requests.

/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t bpf bpf /sys/fs/bpf
mount -t tracefs tracefs /sys/kernel/tracing
mount -t cgroup2 cgroup /sys/fs/cgroup
ip link set lo up
# The arm64 machine has no clock driver built in, and the Go agent finds no
# processes in 1970.
[ "$(date +%Y)" -gt 1970 ] || date -s '2026-01-01 00:00:00' >/dev/null
cd /obi || poweroff -f

echo "KERNEL $(uname -r)"
./goserver &
go_pid=$!
./server &
c_pid=$!
./hop sink &
./hop &
hop_pid=$!
# replay, inject or load
mode=$(sed -n 's/.*obi.mode=\([a-z]*\).*/\1/p' /proc/cmdline)
sleep 1

ready=0
if [ -x ./obi ]; then
    export OTEL_EBPF_OPEN_PORT=18080,18081 OTEL_EBPF_TRACE_PRINTER=json
    expected=2
    if [ "$mode" = inject ]; then
        export OTEL_EBPF_OPEN_PORT=18082 OTEL_EBPF_BPF_CONTEXT_PROPAGATION=headers
        expected=1
    fi
    # Only debug logs say when an executable's probes are attached.
    [ "$mode" = load ] || export OTEL_EBPF_LOG_LEVEL=DEBUG
    ./obi >/agent.log 2>&1 &
    agent_pid=$!
    is_ready() { [ "$(grep -c 'new executable for discovered process' /agent.log)" -eq $expected ]; }
else
    run="./ld.so --library-path /obi ./obi-rust-loader"
    $run load objects/*.o >/load.log 2>&1
    grep -aE '^(LOADED|SKIPPED|FAILED|TOTAL|libbpf: .*failed)' /load.log
    pids="$go_pid $c_pid"
    injector=
    if [ "$mode" = inject ]; then
        pids=$hop_pid
        injector="--inject objects/tpinjector.o"
    fi
    # shellcheck disable=SC2086
    $run trace $injector objects/generictracer.o objects/gotracer.o $pids >/agent.log 2>&1 &
    agent_pid=$!
    is_ready() { grep -q '^READY' /agent.log; }
fi

if [ "$mode" = load ]; then
    is_ready() {
        wget -q -O /dev/null http://127.0.0.1:18081/ready
        grep -q /ready /agent.log
    }
fi

for _ in $(seq 120); do
    if is_ready; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ] || echo "FAILED agent did not become ready"
sleep 8

usage() {
    awk -v when="$1" '{print "CPU", when, $14, $15}' "/proc/$agent_pid/stat"
    sed -n "s/^VmRSS: */MEMORY $1 /p" "/proc/$agent_pid/status"
}

case $mode in
inject)
    for _ in 1 2 3; do wget -q -O /dev/null http://127.0.0.1:18082/hop; done
    sleep 5
    cat /agent.log
    ;;
load)
    usage before
    ./hop load 30000
    sleep 8
    usage after
    echo "SPANS $(grep -o '/sink' /agent.log | wc -l)"
    kill $agent_pid
    sleep 3
    ./hop load 30000
    ;;
*)
    ./goserver http://127.0.0.1:18080
    ./goserver http://127.0.0.1:18081
    sleep 5
    cat /agent.log
    ;;
esac
poweroff -f
