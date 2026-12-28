// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
)

type actionProcess struct {
	t      *testing.T
	pid    app.PID
	input  io.Writer
	output *bufio.Scanner
	tracer *ProcessTracer
}

func startActionProcess(t *testing.T) *actionProcess {
	t.Helper()
	binary := os.Getenv("OBI_ACTION_TEST_BINARY")
	if binary == "" {
		binary = buildActionFixture(t)
	}
	return startActionBinary(t, binary)
}

func startActionBinary(t *testing.T, binary string) *actionProcess {
	t.Helper()
	require.Equal(t, 0, os.Geteuid(), "requires BPF privileges")
	require.NoError(t, rlimit.RemoveMemlock())
	command := exec.CommandContext(t.Context(), binary)
	input, err := command.StdinPipe()
	require.NoError(t, err)
	output, err := command.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, command.Start())
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	process := &actionProcess{
		t: t, pid: app.PID(command.Process.Pid), input: input, output: bufio.NewScanner(output),
		tracer: &ProcessTracer{symbols: NewSymbolCache(config.DefaultDynamicInstrumentationConfig())},
	}
	require.True(t, process.output.Scan())
	require.Equal(t, "READY", process.output.Text())
	return process
}

func (p *actionProcess) call(code string) string {
	p.t.Helper()
	_, err := io.WriteString(p.input, code+"\n")
	require.NoError(p.t, err)
	require.True(p.t, p.output.Scan(), "the process must survive the action")
	return p.output.Text()
}

func (p *actionProcess) attach(action config.DynamicActionSpec, ttl time.Duration) *dynaction.Action {
	p.t.Helper()
	action.Name = "test"
	require.NoError(p.t, action.Validate())
	attached, err := p.tracer.AttachLiveAction(p.pid, &action, time.Now().Add(ttl))
	if errors.Is(err, dynaction.ErrRegisterWritesUnsupported) {
		p.t.Skip(err)
	}
	require.NoError(p.t, err)
	p.t.Cleanup(func() { attached.Close() })
	return attached.(*dynaction.Action)
}

const (
	unchangedFrog  = `RESULT discount=500 fetch="rows",5000,<nil> add=106 ratio=3 inlined=2`
	unchangedOther = `RESULT discount=500 fetch="rows",5000,<nil> add=105 ratio=3 inlined=2`
)

func TestLiveActionSkipsMatchingCalls(t *testing.T) {
	process := startActionProcess(t)
	action := process.attach(config.DynamicActionSpec{
		Function: "main.discount",
		When:     []config.DynamicActionCondition{{Arg: "arg0", Value: "FROG20"}},
		Skip:     &config.DynamicActionSkip{Returns: []string{"arg1"}},
	}, time.Minute)

	require.Contains(t, process.call("FROG20"), "discount=1000 ")
	require.Equal(t, unchangedOther, process.call("OTHER"))
	calls, matched, err := action.Counts()
	require.NoError(t, err)
	require.GreaterOrEqual(t, calls, uint64(2), "Go can enter the unchanged call more than once")
	require.Equal(t, uint64(1), matched, "a skipped call is never entered again")

	require.NoError(t, action.Close())
	require.Equal(t, unchangedFrog, process.call("FROG20"), "detaching must restore the function")
}

func TestLiveActionSkipsWithSeveralResults(t *testing.T) {
	process := startActionProcess(t)
	process.attach(config.DynamicActionSpec{
		Function: "main.fetch",
		When:     []config.DynamicActionCondition{{Arg: "arg2", Value: "true"}},
		Skip:     &config.DynamicActionSkip{Returns: []string{"", "-3", "zero"}},
	}, time.Minute)
	require.Contains(t, process.call("STRICT"), `fetch="",-3,<nil>`)
	require.Contains(t, process.call("OTHER"), `fetch="rows",5000,<nil>`)
}

func TestLiveActionSetsArguments(t *testing.T) {
	process := startActionProcess(t)
	process.attach(config.DynamicActionSpec{
		Function: "main.fetch",
		When:     []config.DynamicActionCondition{{Arg: "arg0", Op: config.DynamicActionGreaterThan, Value: "100"}},
		SetArgs:  map[string]string{"arg0": "100", "arg2": "false"},
	}, time.Minute)
	process.attach(config.DynamicActionSpec{
		Function: "main.discount", SetArgs: map[string]string{"arg0": ""},
	}, time.Minute)
	result := process.call("STRICT")
	require.Contains(t, result, `fetch="rows",100,<nil>`)
	require.Contains(t, result, "discount=1000 ")
}

func TestLiveActionStacksWithoutCorruptingTheCall(t *testing.T) {
	process := startActionProcess(t)
	skip := config.DynamicActionSpec{Function: "main.discount", Skip: &config.DynamicActionSkip{Returns: []string{"7"}}}
	first := process.attach(skip, time.Minute)
	second := process.attach(skip, time.Minute)
	require.Contains(t, process.call("FROG20"), "discount=7 ")
	_, firstMatched, err := first.Counts()
	require.NoError(t, err)
	_, secondMatched, err := second.Counts()
	require.NoError(t, err)
	require.Equal(t, uint64(1), firstMatched+secondMatched)
}

func TestLiveActionExpiresInKernel(t *testing.T) {
	process := startActionProcess(t)
	process.attach(config.DynamicActionSpec{
		Function: "main.discount", Skip: &config.DynamicActionSkip{Returns: []string{"7"}},
	}, 2*time.Second)
	require.Contains(t, process.call("FROG20"), "discount=7 ")
	time.Sleep(2 * time.Second)
	require.Equal(t, unchangedFrog, process.call("FROG20"))
}

func TestLiveActionDryRunOnlyCounts(t *testing.T) {
	process := startActionProcess(t)
	action := process.attach(config.DynamicActionSpec{
		Function: "main.discount", DryRun: true,
		When: []config.DynamicActionCondition{{Arg: "arg0", Op: config.DynamicActionNotEquals, Value: "OTHER"}},
		Skip: &config.DynamicActionSkip{Returns: []string{"0"}},
	}, time.Minute)
	require.Equal(t, unchangedFrog, process.call("FROG20"))
	require.Equal(t, unchangedOther, process.call("OTHER"))
	calls, matched, err := action.Counts()
	require.NoError(t, err)
	require.GreaterOrEqual(t, matched, uint64(1))
	require.Greater(t, calls, matched)
}
