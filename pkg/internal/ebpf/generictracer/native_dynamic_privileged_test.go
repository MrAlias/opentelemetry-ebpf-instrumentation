// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package generictracer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	discexec "go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	obiebpf "go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

type nativeValuesTest struct {
	compiler, source, optimize string
	input                      string
	// expected has the values of each function, by a part of its symbol.
	expected map[string]map[string]string
}

// uprobeTracer leaves out the probes of protocols, so that the test does not need a kernel with kprobes.
type uprobeTracer struct{ *Tracer }

func (*uprobeTracer) KProbes() map[string]ebpfcommon.ProbeDesc { return nil }

func TestNativeDynamicSpanValues(t *testing.T) {
	long := strings.Repeat("a", 126) + "é"
	c := map[string]map[string]string{
		"discount": {"arg0": "FROG20", "arg1": "1000", "return0": "800"},
		"fetch":    {"arg0": "5", "arg2": "1", "arg3": "200", "arg4": "7", "return0": "5309"},
		"lookup":   {"arg0": "FROG20", "arg1": "none", "return0": "found"},
		"fill":     {"arg1": "FROG20", "return0": "FROG20"},
	}
	cpp := map[string]map[string]string{
		"4Cart8discount": {"arg1": "FROG20", "arg2": "10", "return0": "800"},
		"4Cart7allowed":  {"arg1": "FROG20", "arg2": "3", "return0": "1"},
		"4Cart8describe": {"arg1": "7", "return0": "cart 7"},
		"shop6prefix":    {"arg0": "FROG20", "arg1": "3", "return0": "FRO"},
	}
	rust := map[string]map[string]string{
		"4Cart8discount": {"arg1": "FROG20", "arg2": "10", "return0": "800"},
		"fixture5label":  {"arg0": "FROG20", "arg1": "short", "return0": "FROG20"},
		"fixture6suffix": {"arg0": "FROG20", "arg1": "2"},
	}
	for name, test := range map[string]nativeValuesTest{
		"c-O0":    {"gcc", "fixture.c", "-O0", "FROG20", c},
		"c-O2":    {"gcc", "fixture.c", "-O2", "FROG20", c},
		"clang":   {"clang", "fixture.c", "-O2", "FROG20", c},
		"cpp-O2":  {"g++", "fixture.cpp", "-O2", "FROG20", cpp},
		"rust-O0": {"rustc", "fixture.rs", "-Copt-level=0", "FROG20", rust},
		"rust-O3": {"rustc", "fixture.rs", "-Copt-level=3", "FROG20", rust},
		"empty": {"g++", "fixture.cpp", "-O2", "", map[string]map[string]string{
			"4Cart8discount": {"arg1": "", "arg2": "10", "return0": "1000"},
			"shop6prefix":    {"arg0": "", "arg1": "3", "return0": ""},
		}},
		"truncated": {"rustc", "fixture.rs", "-Copt-level=3", long, map[string]map[string]string{
			"4Cart8discount": {"arg1": long[:126], "arg2": "10", "return0": "1000"},
		}},
	} {
		t.Run(name, func(t *testing.T) { requireNativeValues(t, test) })
	}
}

func requireNativeValues(t *testing.T, test nativeValuesTest) {
	if _, err := exec.LookPath(test.compiler); err != nil {
		t.Skip(err)
	}
	binary := filepath.Join(t.TempDir(), "fixture")
	source := filepath.Join("..", "..", "..", "ebpf", "testdata", "liveaction_native", test.source)
	output, err := exec.CommandContext(t.Context(), test.compiler, "-g", test.optimize, "-o", binary, source).CombinedOutput()
	require.NoError(t, err, string(output))

	command := exec.CommandContext(t.Context(), binary)
	stdin, err := command.StdinPipe()
	require.NoError(t, err)
	stdout, err := command.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, command.Start())
	t.Cleanup(func() { _ = stdin.Close(); _ = command.Wait() })
	require.True(t, bufio.NewScanner(stdout).Scan())
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	pid := app.PID(command.Process.Pid)

	cfg := obi.DefaultConfig
	cfg.DynamicInstrumentation.Enabled = true
	filters := ebpfcommon.NewPIDsFilter(&cfg.Discovery, slog.Default(), imetrics.NoopReporter{})
	events := ebpfcommon.NewEBPFEventContext()
	events.CommonPIDsFilter = filters
	tracer := obiebpf.NewProcessTracer(obiebpf.Generic, []obiebpf.Tracer{&uprobeTracer{New(filters, &cfg, imetrics.NoopReporter{})}}, &cfg, imetrics.NoopReporter{})
	require.NoError(t, tracer.Init(events, &cfg))
	ctx, cancel := context.WithCancel(t.Context())
	queue := msg.NewQueue[[]request.Span](msg.ChannelBufferLen(100))
	spans := queue.Subscribe(msg.SubscriberName("native-values"))
	done := make(chan struct{})
	go func() { defer close(done); tracer.Run(ctx, events, queue) }()
	t.Cleanup(func() { cancel(); <-done; queue.Close() })

	ns, err := procs.FindNamespace(pid)
	require.NoError(t, err)
	tracer.AllowPID(pid, ns, discexec.New(discexec.Init{
		Pid: pid, Ns: ns, CmdExePath: binary, Service: svc.Attrs{UID: svc.UID{Name: "native-values"}},
	}))
	cookie := uint64(0)
	for part := range test.expected {
		symbols, err := tracer.ResolveLiveSymbols(pid, "*"+part+"*")
		require.NoError(t, err)
		cookie++
		probe, err := tracer.AttachLiveSpan(pid, ns, &config.CustomSpanSpec{
			Name: part, On: config.CustomSpanTarget{FunctionSpan: exactSymbol(symbols, part)},
		}, cookie, part, 1)
		require.NoError(t, err)
		t.Cleanup(func() { _ = probe.Close() })
	}
	_, err = fmt.Fprintln(stdin, test.input)
	require.NoError(t, err)
	require.Equal(t, test.expected, collectNativeValues(t, spans, len(test.expected)))
}

func exactSymbol(symbols []string, part string) string {
	for _, symbol := range symbols {
		if symbol == part {
			return symbol
		}
	}
	return symbols[0]
}

func collectNativeValues(t *testing.T, spans <-chan []request.Span, count int) map[string]map[string]string {
	received := map[string]map[string]string{}
	deadline := time.After(5 * time.Second)
	for len(received) < count {
		select {
		case batch := <-spans:
			for i := range batch {
				if batch[i].Type != request.EventTypeCustomSpan || received[batch[i].Method] != nil {
					continue
				}
				values := maps.Clone(batch[i].CustomSpan.Attrs)
				maps.DeleteFunc(values, func(name, _ string) bool { return strings.HasPrefix(name, "probe.") })
				received[batch[i].Method] = values
			}
		case <-deadline:
			t.Fatalf("missing spans: %v", received)
		}
	}
	return received
}
