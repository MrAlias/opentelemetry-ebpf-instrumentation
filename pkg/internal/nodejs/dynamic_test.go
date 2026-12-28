// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package nodejs

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/agentctl"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestNodeDynamicControl(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture, err := filepath.Abs("spanbridge_test/dynamic_fixture.cjs")
	require.NoError(t, err)
	agent, err := filepath.Abs("dynamic.js")
	require.NoError(t, err)
	script := `require(process.argv[1]);
const fs = require('fs'); const original = fs.existsSync;
fs.existsSync = path => {
 if (typeof path === 'string' && path.startsWith('/dev/null/obi-dy/r')) {
  console.log(path.slice(18)); return false;
 }
 return original(path);
};
require(process.argv[2]); setInterval(() => {}, 1000);`
	cmd := exec.CommandContext(ctx, node, "-e", script, fixture, agent)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	scanner := bufio.NewScanner(stdout)
	require.True(t, scanner.Scan())
	announcement := scanner.Text()
	require.Len(t, announcement, 64)
	pid := app.PID(cmd.Process.Pid)
	cfg := config.DefaultDynamicInstrumentationConfig()
	events := ebpfcommon.NewEBPFEventContext()
	registry := NewDynamicRegistry(ctx, cfg, events)
	target := registry.Target(pid, nil)
	require.Same(t, target, registry.Target(pid, nil))
	_, err = target.ResolveLiveSymbols(pid, "*")
	require.ErrorContains(t, err, "not ready")
	raw := make([]byte, 40)
	raw[0] = nodeDynamicReadyEvent
	binary.LittleEndian.PutUint32(raw[4:], uint32(pid))
	port, err := strconv.ParseUint(announcement[:16], 16, 32)
	require.NoError(t, err)
	binary.LittleEndian.PutUint32(raw[8:], uint32(port))
	token, err := hex.DecodeString(announcement[16:48])
	require.NoError(t, err)
	copy(raw[16:], token)
	revision, err := strconv.ParseUint(announcement[48:], 16, 64)
	require.NoError(t, err)
	binary.LittleEndian.PutUint64(raw[32:], revision)
	handled, err := events.HandleInternalEvent(&ringbuf.Record{RawSample: raw})
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, target.LiveSymbolsChanged())
	require.False(t, target.LiveSymbolsChanged())
	symbols, err := target.ResolveLiveSymbols(pid, "*dynamic_fixture.cjs:exports.{inner,outer}")
	require.NoError(t, err)
	require.Len(t, symbols, 2)
	require.True(t, strings.HasSuffix(symbols[0], ":exports.inner"))
	_, err = target.Command(ctx, agentctl.Request{Operation: agentctl.Attach, Name: symbols[0], Cookie: 99})
	require.NoError(t, err)
	_, err = target.Command(ctx, agentctl.Request{Operation: agentctl.Detach, Cookie: 99})
	require.NoError(t, err)
	_, err = target.Command(ctx, agentctl.Request{Operation: agentctl.Attach, Name: "missing", Cookie: 100})
	require.ErrorContains(t, err, "No writable")
	registry.Remove(pid)
	_, cached := registry.symbols.Get(pid, target.start, revision)
	require.False(t, cached)
	require.NotSame(t, target, registry.Target(pid, nil))
}

func TestDynamicAgentInjection(t *testing.T) {
	cfg := obi.DefaultConfig
	cfg.NodeJS.Enabled = true
	cfg.DynamicInstrumentation.Enabled = true
	injector := NewNodeInjector(&cfg)
	require.True(t, injector.Enabled())
	require.Contains(t, injector.agentCode(), _dynamicCode)
	require.Contains(t, injector.agentCode(), tracesEnabledOn)
	require.Contains(t, injector.agentCode(), ctxHookEnabledOn)
	cfg.DynamicInstrumentation.Enabled = false
	require.NotContains(t, NewNodeInjector(&cfg).agentCode(), _dynamicCode)
}

// nodeActionProcess runs the agent and evaluates the expressions that tests send to it.
type nodeActionProcess struct {
	t      *testing.T
	target *DynamicTarget
	pid    app.PID
	stdin  io.Writer
	lines  *bufio.Scanner
}

func startNodeActionProcess(t *testing.T) *nodeActionProcess {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	script := `const fixture = require(process.argv[1]);
const fs = require('fs'); const original = fs.existsSync;
let ready = false;
fs.existsSync = path => {
 if (typeof path === 'string' && path.startsWith('/dev/null/obi-dy/')) {
  const signal = path.slice(17);
  if (signal[0] === 'r' && !ready) { ready = true; console.log(signal.slice(1)); }
  if (signal[0] === 'e') globalThis.lastSpan = JSON.parse(signal.slice(33));
  return false;
 }
 return original(path);
};
require(process.argv[2]);
require('readline').createInterface({ input: process.stdin }).on('line', async line => {
 let result;
 try { result = await eval(line); } catch (error) { result = 'thrown: ' + error.message; }
 console.log(result === undefined ? 'undefined' : JSON.stringify(result));
});`
	fixture, err := filepath.Abs("spanbridge_test/dynamic_fixture.cjs")
	require.NoError(t, err)
	agent, err := filepath.Abs("dynamic.js")
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, "-e", script, fixture, agent)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	lines := bufio.NewScanner(stdout)
	require.True(t, lines.Scan())
	pid := app.PID(cmd.Process.Pid)
	registry := NewDynamicRegistry(t.Context(), config.DefaultDynamicInstrumentationConfig(), ebpfcommon.NewEBPFEventContext())
	target := registry.Target(pid, nil)
	require.NoError(t, registry.handleReady(&ringbuf.Record{RawSample: nodeAnnouncement(t, pid, lines.Text())}))
	return &nodeActionProcess{t: t, target: target, pid: pid, stdin: stdin, lines: lines}
}

func nodeAnnouncement(t *testing.T, pid app.PID, text string) []byte {
	require.Len(t, text, 64)
	raw := make([]byte, 40)
	raw[0] = nodeDynamicReadyEvent
	binary.LittleEndian.PutUint32(raw[4:], uint32(pid))
	port, err := strconv.ParseUint(text[:16], 16, 32)
	require.NoError(t, err)
	binary.LittleEndian.PutUint32(raw[8:], uint32(port))
	_, err = hex.Decode(raw[16:32], []byte(text[16:48]))
	require.NoError(t, err)
	revision, err := strconv.ParseUint(text[48:], 16, 64)
	require.NoError(t, err)
	binary.LittleEndian.PutUint64(raw[32:], revision)
	return raw
}

func (p *nodeActionProcess) eval(expression string) string {
	_, err := io.WriteString(p.stdin, expression+"\n")
	require.NoError(p.t, err)
	require.True(p.t, p.lines.Scan())
	return p.lines.Text()
}

func (p *nodeActionProcess) symbol(name string) string {
	names, err := p.target.ResolveLiveSymbols(p.pid, "*dynamic_fixture.cjs:exports."+name)
	require.NoError(p.t, err)
	require.Len(p.t, names, 1)
	return names[0]
}

func (p *nodeActionProcess) attach(function string, action config.DynamicActionSpec) *agentctl.Action {
	action.Name, action.Function = "test", p.symbol(function)
	require.NoError(p.t, action.Validate())
	attached, err := p.target.AttachLiveAction(p.pid, &action, time.Now().Add(time.Minute))
	require.NoError(p.t, err)
	return attached.(*agentctl.Action)
}

func skipReturning(values ...string) *config.DynamicActionSkip {
	return &config.DynamicActionSkip{Returns: values}
}

func TestNodeActionSkipsMatchingCalls(t *testing.T) {
	p := startNodeActionProcess(t)
	action := p.attach("discount", config.DynamicActionSpec{
		When: []config.DynamicActionCondition{{Arg: "arg0", Value: "FROG20"}, {Arg: "arg1", Op: config.DynamicActionGreaterThan, Value: "10"}},
		Skip: skipReturning("arg1"),
	})
	require.Equal(t, "100", p.eval(`fixture.discount('FROG20', 100)`))
	require.Equal(t, "80", p.eval(`fixture.discount('OTHER', 100)`))
	require.Equal(t, "8", p.eval(`fixture.discount('FROG20', 10)`))
	require.Equal(t, "80", p.eval(`fixture.discount(undefined, 100)`))
	calls, matched, err := action.Counts()
	require.NoError(t, err)
	require.Equal(t, []uint64{4, 1}, []uint64{calls, matched})

	require.NoError(t, action.Close())
	require.Equal(t, "80", p.eval(`fixture.discount('FROG20', 100)`))
}

func TestNodeActionReturnsValues(t *testing.T) {
	p := startNodeActionProcess(t)
	for value, want := range map[string]string{
		"7": "7", "text": `"text"`, `"7"`: `"7"`, `{"ok":true}`: `{"ok":true}`, "null": "null", "zero": "undefined",
	} {
		action := p.attach("discount", config.DynamicActionSpec{Skip: skipReturning(value)})
		require.Equal(t, want, p.eval(`fixture.discount('A', 100)`), value)
		require.NoError(t, action.Close())
	}

	action := p.attach("fetchPrice", config.DynamicActionSpec{Skip: skipReturning("5")})
	require.Equal(t, `"5"`, p.eval(`fixture.fetchPrice(1).then(String)`))
	require.NoError(t, action.Close())
}

func TestNodeActionFails(t *testing.T) {
	p := startNodeActionProcess(t)
	fail := config.DynamicActionSpec{Skip: &config.DynamicActionSkip{Error: "disabled"}}
	p.attach("discount", fail)
	p.attach("fetchPrice", fail)
	require.Equal(t, `"thrown: disabled"`, p.eval(`fixture.discount('A', 100)`))
	require.Equal(t, `"rejected disabled"`, p.eval(`fixture.fetchPrice(1).catch(error => 'rejected ' + error.message)`))
}

func TestNodeActionReplacesArguments(t *testing.T) {
	p := startNodeActionProcess(t)
	p.attach("discount", config.DynamicActionSpec{SetArgs: map[string]string{"arg1": "50"}})
	p.attach("identity", config.DynamicActionSpec{SetArgs: map[string]string{"arg0": "12"}})
	p.attach("Worker.prototype.run", config.DynamicActionSpec{SetArgs: map[string]string{"arg0": "1"}})
	require.Equal(t, "40", p.eval(`fixture.discount('A', 100)`))
	require.Equal(t, `"12"`, p.eval(`fixture.identity('text')`), "an argument keeps its type")
	require.Equal(t, "12", p.eval(`fixture.identity(3)`))
	require.Equal(t, "true", p.eval(`fixture.identity(true)`), "12 is not a boolean")
	require.Equal(t, "5", p.eval(`new fixture.Worker(4).run(100)`))
}

func TestNodeActionDryRunAndSession(t *testing.T) {
	p := startNodeActionProcess(t)
	action := p.attach("discount", config.DynamicActionSpec{Skip: skipReturning("1"), DryRun: true})
	require.Equal(t, "80", p.eval(`fixture.discount('A', 100)`))
	calls, matched, err := action.Counts()
	require.NoError(t, err)
	require.Equal(t, []uint64{1, 1}, []uint64{calls, matched})
	require.NoError(t, action.Close())

	p.attach("discount", config.DynamicActionSpec{Skip: skipReturning("1")})
	require.Equal(t, "1", p.eval(`fixture.discount('A', 100)`))
	duplicate := config.DynamicActionSpec{Function: p.symbol("discount"), Skip: skipReturning("2")}
	_, err = p.target.AttachLiveAction(p.pid, &duplicate, time.Now().Add(time.Minute))
	require.ErrorContains(t, err, "already has an action")

	restarted := &DynamicTarget{
		ctx: t.Context(), timeout: p.target.timeout, pid: p.pid, start: p.target.start,
		port: p.target.port, token: p.target.token, session: [16]byte{1},
	}
	_, err = restarted.Command(t.Context(), agentctl.Request{Operation: agentctl.List})
	require.NoError(t, err)
	require.Equal(t, "80", p.eval(`fixture.discount('A', 100)`), "a new OBI removes the actions of the previous one")
}

func TestNodeActionStopsWithoutRenewal(t *testing.T) {
	p := startNodeActionProcess(t)
	now := p.eval("performance.now()")
	require.NotEmpty(t, now)
	p.attach("discount", config.DynamicActionSpec{Skip: skipReturning("1")})
	p.eval("globalThis.realNow = performance.now.bind(performance); performance.now = () => realNow() + 31000; 0")
	require.Equal(t, "80", p.eval(`fixture.discount('A', 100)`))
}

func TestNodeActionExpires(t *testing.T) {
	p := startNodeActionProcess(t)
	action := config.DynamicActionSpec{Function: p.symbol("discount"), Skip: skipReturning("1")}
	_, err := p.target.AttachLiveAction(p.pid, &action, time.Now().Add(500*time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, "1", p.eval(`fixture.discount('A', 100)`))
	require.Eventually(t, func() bool { return p.eval(`fixture.discount('A', 100)`) == "80" }, 5*time.Second, 50*time.Millisecond)
}

func TestNodeActionWithSpan(t *testing.T) {
	p := startNodeActionProcess(t)
	span := agentctl.Request{Operation: agentctl.Attach, Name: p.symbol("discount"), Cookie: 9}
	_, err := p.target.Command(t.Context(), span)
	require.NoError(t, err)
	action := p.attach("discount", config.DynamicActionSpec{Skip: skipReturning("1")})
	require.Equal(t, "1", p.eval(`fixture.discount('A', 100)`))
	require.JSONEq(t, `{"arg0":"A","arg1":"100","return0":"1"}`, p.eval(`lastSpan.attrs`))
	require.NoError(t, action.Close())
	require.Equal(t, "80", p.eval(`fixture.discount('A', 100)`))
	require.Equal(t, `"80"`, p.eval(`lastSpan.attrs.return0`), "removing the action keeps the span")
}

func TestNodeSignature(t *testing.T) {
	p := startNodeActionProcess(t)
	signature, err := p.target.ResolveLiveSignature(p.pid, p.symbol("discount"))
	require.NoError(t, err)
	require.True(t, signature.CanFail)
	require.Len(t, signature.Args, 2)
	require.Equal(t, []config.DynamicFunctionValue{{Name: "return0", Type: "any", Kind: config.DynamicValueAny}}, signature.Results)

	signature, err = p.target.ResolveLiveSignature(p.pid, "missing")
	require.NoError(t, err)
	require.Contains(t, signature.ActionError, "No writable")
}
