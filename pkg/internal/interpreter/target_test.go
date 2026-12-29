// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package interpreter

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/agentctl"
)

type application struct {
	t      *testing.T
	kind   svc.InstrumentableType
	pid    app.PID
	input  io.Writer
	output *bufio.Scanner
}

// interpreters returns the installed interpreters. OBI_TEST_INTERPRETERS can list others.
func interpreters(names ...string) []string {
	var paths []string
	for _, name := range append(names, filepath.SplitList(os.Getenv("OBI_TEST_INTERPRETERS"))...) {
		path, err := exec.LookPath(name)
		if err == nil && strings.HasPrefix(filepath.Base(path), strings.TrimRight(names[0], "3")) {
			paths = append(paths, path)
		}
	}
	return paths
}

func forEachInterpreter(t *testing.T, names []string, run func(*testing.T, string)) {
	if os.Geteuid() != 0 {
		t.Skip("stopping threads of another process requires root")
	}
	paths := interpreters(names...)
	if len(paths) == 0 {
		t.Skipf("%s is not installed", names[0])
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			run(t, path)
		})
	}
}

func start(t *testing.T, kind svc.InstrumentableType, command string, args ...string) *application {
	cmd := exec.Command(command, args...)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	output, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	a := &application{t: t, kind: kind, pid: app.PID(cmd.Process.Pid), input: input, output: bufio.NewScanner(output)}
	t.Cleanup(func() {
		_ = input.Close()
		require.NoError(t, cmd.Wait(), "the application must exit normally")
	})
	require.Equal(t, "ready", a.read())
	return a
}

func (a *application) read() string {
	require.True(a.t, a.output.Scan(), "the application exited")
	return a.output.Text()
}

func (a *application) eval(expression string) string {
	_, err := fmt.Fprintln(a.input, expression)
	require.NoError(a.t, err)
	return a.read()
}

func (a *application) target() *Target {
	cfg := config.DefaultDynamicInstrumentationConfig()
	cfg.AllowActions, cfg.InterpreterAgents = true, true
	return NewRegistry(a.t.Context(), cfg).Target(a.pid, a.kind, nil)
}

type step struct {
	name, function string
	when           []config.DynamicActionCondition
	skip           *config.DynamicActionSkip
	set            map[string]string
	dryRun         bool
	// Expressions and what they evaluate to while the action is attached.
	want           map[string]string
	calls, matched uint64
}

func (a *application) check(target *Target, steps []step) {
	for _, s := range steps {
		original := map[string]string{}
		for expression := range s.want {
			original[expression] = a.eval(expression)
		}
		action := &config.DynamicActionSpec{Name: s.name, Function: s.function, When: s.when, Skip: s.skip, SetArgs: s.set, DryRun: s.dryRun}
		attached, err := target.AttachLiveAction(a.pid, action, inOneMinute())
		require.NoError(a.t, err, s.name)
		for expression, want := range s.want {
			require.Equal(a.t, want, a.eval(expression), "%s: %s", s.name, expression)
		}
		calls, matched, err := attached.(*agentctl.Action).Counts()
		require.NoError(a.t, err)
		require.Equal(a.t, []uint64{s.calls, s.matched}, []uint64{calls, matched}, s.name)
		require.NoError(a.t, attached.Close())
		for expression, want := range original {
			require.Equal(a.t, want, a.eval(expression), "%s: %s after removal", s.name, expression)
		}
	}
}

// checkIdle loads the agent while the main thread of the application waits for input.
func checkIdle(a *application) {
	names, err := a.target().ResolveLiveSymbols(a.pid, "*")
	require.NoError(a.t, err)
	require.NotEmpty(a.t, names)
	require.Equal(a.t, "3", a.eval("1 + 2"), "the application must continue to wait for its input")
}

func TestIdlePython(t *testing.T) {
	forEachInterpreter(t, []string{"python3"}, func(t *testing.T, python string) {
		checkIdle(start(t, svc.InstrumentablePython, python, "testdata/app.py", "idle"))
	})
}

func TestIdleRuby(t *testing.T) {
	forEachInterpreter(t, []string{"ruby"}, func(t *testing.T, ruby string) {
		checkIdle(start(t, svc.InstrumentableRuby, ruby, "testdata/app.rb", "idle"))
	})
}

func inOneMinute() time.Time { return time.Now().Add(time.Minute) }

func when(arg string, op config.DynamicActionOperator, value string) []config.DynamicActionCondition {
	return []config.DynamicActionCondition{{Arg: arg, Op: op, Value: value}}
}

func returns(values ...string) *config.DynamicActionSkip {
	return &config.DynamicActionSkip{Returns: values}
}

func TestPythonActions(t *testing.T) {
	forEachInterpreter(t, []string{"python3"}, func(t *testing.T, python string) {
		a := start(t, svc.InstrumentablePython, python, "testdata/app.py")
		target := a.target()

		names, err := target.ResolveLiveSymbols(a.pid, "*")
		require.NoError(t, err)
		require.Subset(t, names, []string{
			"__main__.charge", "__main__.decorated", "__main__.add_five", "__main__.fetch", "__main__.Cart.total",
			"__main__.Cart.tax", "__main__.Cart.create", "__main__.Cart.owner",
		})
		for _, name := range names {
			require.NotRegexp(t, `^(json|asyncio|obi|importlib)\.`, name, "not part of the application")
		}
		require.NotContains(t, names, "__main__.countdown", "generators are not supported")

		signature, err := target.ResolveLiveSignature(a.pid, "__main__.charge")
		require.NoError(t, err)
		require.Len(t, signature.Args, 3)
		require.Equal(t, "coupon", signature.Args[1].Parameter)
		require.True(t, signature.CanFail)

		a.check(target, []step{
			{
				name: "return a constant to matching calls", function: "__main__.charge",
				when: when("arg1", "equals", "FROG20"), skip: returns(`{"ok": [1, null]}`),
				want: map[string]string{
					`charge(1, "FROG20")`: "{'ok': [1, None]}", `charge(1, coupon="FROG20")`: "{'ok': [1, None]}", `charge(1)`: "1 'NONE' 3",
				}, calls: 3, matched: 2,
			},
			{
				name: "return an argument", function: "__main__.charge", when: when("arg1", "equals", "NONE"), skip: returns("arg2"),
				want: map[string]string{`charge(1)`: "3", `charge(1, retries=8)`: "8"}, calls: 2, matched: 2,
			},
			{
				name: "preview", function: "__main__.charge", skip: returns("zero"), dryRun: true,
				want: map[string]string{`charge(1)`: "1 'NONE' 3"}, calls: 1, matched: 1,
			},
			{
				name: "replace arguments", function: "__main__.charge", when: when("arg0", "greater_than", "5"),
				set: map[string]string{"arg0": "5", "arg1": "MAX", "arg2": "0"},
				want: map[string]string{
					`charge(9)`: "5 'MAX' 0", `charge(9.5, retries=1)`: "5.0 'MAX' 0", `charge(5)`: "5 'NONE' 3",
					`charge(Decimal("7.5"), "A")`: "Decimal('5') 'MAX' 0", `charge("9")`: "'9' 'NONE' 3",
				}, calls: 5, matched: 3,
			},
			{
				name: "keep calls whose argument cannot hold the value", function: "__main__.charge", set: map[string]string{"arg0": "many"},
				want: map[string]string{`charge(1)`: "1 'NONE' 3", `charge("few")`: "'many' 'NONE' 3"}, calls: 2, matched: 1,
			},
			{
				name: "fail", function: "__main__.charge", skip: &config.DynamicActionSkip{Error: "turned off"},
				want: map[string]string{`charge(1)`: "RuntimeError: turned off"}, calls: 1, matched: 1,
			},
			{
				name: "function under a decorator", function: "__main__.decorated", skip: returns("7"),
				want: map[string]string{`decorated(1)`: "decorated 7"}, calls: 1, matched: 1,
			},
			{
				name: "closure", function: "__main__.add_five", set: map[string]string{"arg0": "10"},
				want: map[string]string{`add_five(1)`: "15"}, calls: 1, matched: 1,
			},
			{
				name: "coroutine", function: "__main__.fetch", when: when("arg0", "equals", "/slow"), skip: returns("cached"),
				want: map[string]string{`run(fetch("/slow"))`: "cached", `run(fetch("/"))`: "fetched /"}, calls: 2, matched: 1,
			},
			{
				name: "failing coroutine", function: "__main__.fetch", skip: &config.DynamicActionSkip{Error: "turned off"},
				want: map[string]string{`run(fetch("/"))`: "RuntimeError: turned off"}, calls: 1, matched: 1,
			},
			{
				name: "method that uses super", function: "__main__.Cart.total", set: map[string]string{"arg1": "10"},
				want: map[string]string{`Cart().total(1)`: "21"}, calls: 1, matched: 1,
			},
			{
				name: "static method", function: "__main__.Cart.tax", skip: returns("0"),
				want: map[string]string{`Cart.tax(50)`: "0"}, calls: 1, matched: 1,
			},
			{
				name: "class method", function: "__main__.Cart.create", set: map[string]string{"arg1": "X"},
				want: map[string]string{`Cart.create("a")`: "CartX"}, calls: 1, matched: 1,
			},
			{
				name: "property", function: "__main__.Cart.owner", skip: returns("nobody"),
				want: map[string]string{`Cart().owner`: "nobody"}, calls: 1, matched: 1,
			},
		})
		checkSessions(a, target, "__main__.charge", `charge(1)`)
	})
}

func TestRubyActions(t *testing.T) {
	forEachInterpreter(t, []string{"ruby"}, func(t *testing.T, ruby string) {
		a := start(t, svc.InstrumentableRuby, ruby, "-w", "testdata/app.rb")
		target := a.target()

		names, err := target.ResolveLiveSymbols(a.pid, "*")
		require.NoError(t, err)
		require.Subset(t, names, []string{
			"Base#total", "Cart#total", "Cart#charge", "Cart#each_item", "Cart.create", "Cart#secret", "Object#top_level",
		})
		for _, name := range names {
			require.Regexp(t, `^(Base|Cart|Calls|Object|Recorder|Unprintable|BigDecimal|Gem)\b`, name, "not part of the application")
		}

		signature, err := target.ResolveLiveSignature(a.pid, "Cart#charge")
		require.NoError(t, err)
		require.Len(t, signature.Args, 3)
		require.Equal(t, "retries", signature.Args[2].Parameter)
		require.True(t, signature.CanFail)

		a.check(target, []step{
			{
				name: "return a constant to matching calls", function: "Cart#charge",
				when: when("arg1", "equals", "FROG20"), skip: returns(`[1, "two"]`),
				want: map[string]string{
					`Cart.new.charge(1, "FROG20").inspect`: `[1, "two"]`, `Cart.new.charge(1)`: `1 "NONE" 3`,
				}, calls: 2, matched: 1,
			},
			{
				name: "return an argument", function: "Cart#charge", skip: returns("arg0"),
				want: map[string]string{`Cart.new.charge(4)`: "4"}, calls: 1, matched: 1,
			},
			{
				name: "preview", function: "Cart#charge", skip: returns("zero"), dryRun: true,
				want: map[string]string{`Cart.new.charge(1)`: `1 "NONE" 3`}, calls: 1, matched: 1,
			},
			{
				name: "replace arguments", function: "Cart#charge", when: when("arg0", "greater_than", "5"),
				set: map[string]string{"arg0": "5", "arg2": "0"},
				want: map[string]string{
					`Cart.new.charge(9, retries: 1)`: `5 "NONE" 0`, `Cart.new.charge(9.5, "A", retries: 1)`: `5.0 "A" 0`,
					`Cart.new.charge(BigDecimal("7"), retries: 1)`: `0.5e1 "NONE" 0`, `Cart.new.charge("9")`: `"9" "NONE" 3`,
				}, calls: 4, matched: 3,
			},
			{
				name: "keep calls whose argument cannot hold the value", function: "Cart#charge", set: map[string]string{"arg0": "many"},
				want: map[string]string{`Cart.new.charge(1)`: `1 "NONE" 3`, `Cart.new.charge(:few)`: `:many "NONE" 3`}, calls: 2, matched: 1,
			},
			{
				name: "fail", function: "Cart#charge", skip: &config.DynamicActionSkip{Error: "turned off"},
				want: map[string]string{`Cart.new.charge(1)`: "RuntimeError: turned off"}, calls: 1, matched: 1,
			},
			{
				name: "method that calls super", function: "Cart#total", set: map[string]string{"arg0": "10"},
				want: map[string]string{`Cart.new.total(1)`: "21"}, calls: 1, matched: 1,
			},
			{
				name: "method that yields", function: "Cart#each_item", set: map[string]string{"arg0": "4"},
				want: map[string]string{`Cart.new.each_item(2) { |i| i * 10 }`: "60"}, calls: 1, matched: 1,
			},
			{
				name: "singleton method", function: "Cart.create", skip: returns("nobody"),
				want: map[string]string{`Cart.create("a")`: "nobody"}, calls: 1, matched: 1,
			},
			{
				name: "private method", function: "Cart#secret", skip: returns("hidden"),
				want: map[string]string{
					`Cart.new.reveal(1)`: "hidden", `Cart.new.respond_to?(:secret)`: "false",
				}, calls: 1, matched: 1,
			},
			{
				name: "top-level method", function: "Object#top_level", skip: returns("nil"),
				want: map[string]string{`top_level(1)`: "nil"}, calls: 1, matched: 1,
			},
		})
		require.Equal(t, "true", a.eval(`Cart.private_method_defined?(:secret)`))
		checkSessions(a, target, "Cart#charge", `Cart.new.charge(1)`)
	})
}

// checkSessions covers what happens to an action when it expires and when OBI restarts.
func checkSessions(a *application, target *Target, function, call string) {
	t := a.t
	original := a.eval(call)
	action := &config.DynamicActionSpec{Name: "skip", Function: function, Skip: returns("7")}

	const lifetime = 300 * time.Millisecond
	expiring, err := target.AttachLiveAction(a.pid, action, time.Now().Add(lifetime))
	require.NoError(t, err)
	time.Sleep(lifetime)
	require.Equal(t, original, a.eval(call), "the agent must stop an expired action")
	require.NoError(t, expiring.Close())

	attached, err := target.AttachLiveAction(a.pid, action, inOneMinute())
	require.NoError(t, err)
	_, err = target.AttachLiveAction(a.pid, action, inOneMinute())
	require.ErrorContains(t, err, "already has an action")
	require.Equal(t, "7", a.eval(call))

	restarted := a.target()
	_, err = restarted.ResolveLiveSymbols(a.pid, "*")
	require.NoError(t, err)
	require.Equal(t, original, a.eval(call), "a new OBI must remove the actions of the previous one")
	_ = attached.Close()

	_, err = restarted.AttachLiveAction(a.pid, &config.DynamicActionSpec{Function: "missing", Skip: returns()}, inOneMinute())
	require.ErrorContains(t, err, "missing")
}

func TestAgentRequiresOption(t *testing.T) {
	cfg := config.DefaultDynamicInstrumentationConfig()
	cfg.AllowActions = true
	target := NewRegistry(t.Context(), cfg).Target(app.PID(os.Getpid()), svc.InstrumentablePython, nil)
	_, err := target.AttachLiveAction(app.PID(os.Getpid()), &config.DynamicActionSpec{Function: "f"}, inOneMinute())
	require.ErrorContains(t, err, "interpreter_agents")
}
