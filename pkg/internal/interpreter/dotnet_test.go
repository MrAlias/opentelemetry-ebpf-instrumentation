// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package interpreter

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
)

// buildDotnet returns the directory of the test application.
func buildDotnet(t *testing.T) string {
	if os.Geteuid() != 0 {
		t.Skip("copying files to another process requires root")
	}
	if _, err := exec.LookPath("dotnet"); err != nil {
		t.Skip("the .NET SDK is not installed")
	}
	directory := t.TempDir()
	build := exec.Command("dotnet", "build", "testdata/dotnet", "-c", "Release", "-o", directory, "--artifacts-path", t.TempDir())
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))
	return directory
}

// forEachRuntime runs a test with every installed .NET runtime.
func forEachRuntime(t *testing.T, run func(*testing.T, *application)) {
	directory := buildDotnet(t)
	listed, err := exec.Command("dotnet", "--list-runtimes").Output()
	require.NoError(t, err)
	for line := range strings.Lines(string(listed)) {
		name, version, _ := strings.Cut(line, " ")
		version, _, _ = strings.Cut(version, " ")
		if name != "Microsoft.NETCore.App" {
			continue
		}
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			run(t, start(t, svc.InstrumentableDotnet, "dotnet", "exec", "--fx-version", version, directory+"/app.dll"))
		})
	}
}

func fails(message string) *config.DynamicActionSkip {
	return &config.DynamicActionSkip{Error: message}
}

func TestDotnetActions(t *testing.T) {
	forEachRuntime(t, func(t *testing.T, a *application) {
		target := a.target()
		names, err := target.ResolveLiveSymbols(a.pid, "*")
		require.NoError(t, err)
		require.Subset(t, names, []string{
			"Shop.Calls.Charge", "Shop.Cart.Total", "Shop.Repository.Find", "Shop.Point.Move", "Program.Local", "Shop.Cart.get_Lines",
		})
		for _, name := range names {
			require.NotRegexp(t, `^(System|Microsoft|OpenTelemetry)\.|<`, name, "not part of the application")
		}
		require.NotContains(t, names, "Shop.Calls.Iterate", "iterators are not supported")
		require.NotContains(t, names, "Shop.Cart.get_Owner", "the compiler wrote it")

		signature, err := target.ResolveLiveSignature(a.pid, "Shop.Calls.Fetch")
		require.NoError(t, err)
		require.True(t, signature.CanFail, signature.ActionError)
		require.Equal(t, []config.DynamicFunctionValue{{Name: "arg0", Parameter: "value", Type: "System.Int32", Kind: "int", Bits: 32}}, signature.Args)
		require.Equal(t, []config.DynamicFunctionValue{{Name: "return0", Type: "System.Int32", Kind: "int", Bits: 32}}, signature.Results)

		a.check(target, []step{
			{
				name: "return a constant to matching calls", function: "Shop.Calls.Charge", when: when("arg1", "equals", "FROG20"), skip: returns("free"),
				want: map[string]string{"Charge(1)": "1 NONE 3", "Charge(1, FROG20)": "free"}, calls: 2, matched: 1,
			},
			{
				name: "return an argument", function: "Shop.Calls.Charge", skip: returns("arg1"),
				want: map[string]string{"Charge(1, FROG20)": "FROG20"}, calls: 1, matched: 1,
			},
			{
				name: "preview", function: "Shop.Calls.Charge", skip: returns("zero"), dryRun: true,
				want: map[string]string{"Charge(1)": "1 NONE 3"}, calls: 1, matched: 1,
			},
			{
				name: "replace arguments", function: "Shop.Calls.Charge", when: when("arg0", "greater_than", "5"),
				set:  map[string]string{"arg0": "5", "arg1": "MAX", "arg2": "-1"},
				want: map[string]string{"Charge(1)": "1 NONE 3", "Charge(9, FROG20, 7)": "5 MAX -1"}, calls: 2, matched: 1,
			},
			{
				name: "fail", function: "Shop.Calls.Charge", skip: fails("closed"),
				want: map[string]string{"Charge(1)": "InvalidOperationException: closed"}, calls: 1, matched: 1,
			},
			{
				name: "inlined method", function: "Shop.Calls.Inlined", skip: returns("7"),
				want: map[string]string{"Inlined(1)": "70"}, calls: 1, matched: 1,
			},
			{
				name: "decimal and nullable", function: "Shop.Calls.Rate", when: when("arg1", "equals", "2"), set: map[string]string{"arg0": "1.25", "arg1": "zero"},
				want: map[string]string{"Rate(2.5)": "2.5", "Rate(2.5, 2)": "1.25"}, calls: 2, matched: 1,
			},
			{
				name: "enum", function: "Shop.Calls.Paint", when: when("arg0", "equals", "Red"), set: map[string]string{"arg0": "Green"},
				want: map[string]string{"Paint(Red)": "Green"}, calls: 1, matched: 1,
			},
			{
				name: "instance method", function: "Shop.Cart.Total", set: map[string]string{"arg0": "10"},
				want: map[string]string{"Total(3)": "20"}, calls: 1, matched: 1,
			},
			{
				name: "local function", function: "Program.Local", skip: returns("arg0"),
				want: map[string]string{"Local(1)": "1"}, calls: 1, matched: 1,
			},
			{
				name: "generic type", function: "Shop.Repository.Find", when: when("arg0", "equals", "one"), set: map[string]string{"arg0": "none"},
				want: map[string]string{"FindNumber(1)": "0", "Find(ann)": "ann"}, calls: 2, matched: 1,
			},
			{
				name: "struct", function: "Shop.Point.Move", skip: returns("zero"),
				want: map[string]string{"Struct": "0,0"}, calls: 1, matched: 1,
			},
			{
				name: "method without a result", function: "Shop.Cart.Reset", skip: &config.DynamicActionSkip{}, dryRun: true,
				want: map[string]string{"Reset": "1"}, calls: 1, matched: 1,
			},
			{
				name: "async", function: "Shop.Calls.Fetch", when: when("arg0", "equals", "2"), skip: returns("9"),
				want: map[string]string{"Fetch(2)": "9", "Race": "2 9"}, calls: 3, matched: 2,
			},
			{
				name: "async failure", function: "Shop.Calls.FetchValue", skip: fails("closed"),
				want: map[string]string{"FetchValue(2)": "InvalidOperationException: closed"}, calls: 1, matched: 1,
			},
			{
				name: "async without a result", function: "Shop.Calls.Save", skip: &config.DynamicActionSkip{},
				want: map[string]string{"Save": "saved"}, calls: 1, matched: 1,
			},
		})

		for problem, action := range map[string]config.DynamicActionSpec{
			"methods are named":   {Function: "Shop.Calls.Overloaded", Skip: returns("zero")},
			"is not a System.Int": {Function: "Shop.Calls.Charge", SetArgs: map[string]string{"arg0": "many"}},
			"has no arg7":         {Function: "Shop.Calls.Charge", SetArgs: map[string]string{"arg7": "1"}},
			"has 0 values":        {Function: "Shop.Calls.Charge", Skip: &config.DynamicActionSkip{}},
			"actions cannot use":  {Function: "Shop.Calls.Sum", When: when("arg0", "equals", "1"), Skip: returns("1")},
			"arg1 is a":           {Function: "Shop.Calls.Charge", SetArgs: map[string]string{"arg0": "arg1"}},
			"are not supported":   {Function: "Shop.Repository.Find", Skip: returns("zero")},
			"no loaded .NET":      {Function: "Shop.Calls.Missing", Skip: returns("1")},
		} {
			_, err := target.AttachLiveAction(a.pid, &action, inOneMinute())
			require.ErrorContains(t, err, problem)
		}
		require.Equal(t, "1 NONE 3", a.eval("Charge(1)"))
	})
}

// recordedTasks waits for calls to end, because a task can have a result a moment before that.
func (a *application) recordedTasks(calls int) []message {
	var messages []message
	require.Eventually(a.t, func() bool {
		messages = append(messages, a.recorded("recorded")...)
		return strings.Count(operations(messages), "e") == calls
	}, time.Second, time.Millisecond)
	return messages
}

func TestDotnetSpans(t *testing.T) {
	forEachRuntime(t, func(t *testing.T, a *application) {
		target := a.attach("Shop.Calls.Nested", "Shop.Calls.Double", "Shop.Calls.Race", "Shop.Calls.Step", "Shop.Calls.Fetch",
			"Shop.Calls.Show", "Shop.Calls.Branches", "Shop.Calls.TryParse", "Shop.Calls.Sum", "Shop.Calls.FetchValue", "Shop.Calls.SdkChild", "Shop.Cart.Reset")
		a.eval("recorded")
		checkMessages(a, "Nested(3, 2)", "Nested(3, -1)", "recorded")

		for argument, want := range map[string]string{
			"text": "text", "null": "null", "1.5": "1.5", "list": "[1, 'two', {'three': 3.5}]", "cart": "Cart(Owner='ann', Resets=1)",
			"record": "Order(Id=7, Code='FROG20')", "nested": "[[<Int32[]>]]", "long": strings.Repeat("é", 63), "quoted": "a \"b\"\n\\",
		} {
			a.eval("Show(" + argument + ")")
			require.Equal(t, want, a.recorded("recorded")[1].Attributes["arg0"], argument)
		}
		a.eval("Show(query)")
		require.Regexp(t, "^<.*>$", a.recorded("recorded")[1].Attributes["arg0"], "a query must not run")

		for expression, want := range map[string]string{
			"Branches(1)": "one", "Branches(2)": "two", "Branches(3)": "three", "Branches(-1)": "ArgumentException: negative",
			"Parse(12)": "12", "Sum": "6", "Reset": "1",
		} {
			require.Equal(t, want, a.eval(expression))
			require.Len(t, a.recorded("recorded"), 3, expression)
		}

		a.eval("Sum")
		require.Equal(t, map[string]string{"return0": "6"}, a.recorded("recorded")[1].Attributes, "a span of memory cannot be read")

		require.Equal(t, "4", a.eval("FetchValue(2)"))
		require.Contains(t, fmt.Sprint(a.recordedTasks(1)), "map[arg0:2 return0:4]", "the caller and OBI both need the value")

		require.Equal(t, "2 4", a.eval("Race"))
		messages := a.recordedTasks(5)
		ended := map[string]message{}
		for _, m := range messages {
			if m.operation == "e" {
				ended[m.key] = m
			}
			if m.operation == "s" && m.key != messages[0].key {
				require.Equal(t, messages[0].trace, m.trace)
			}
		}
		require.Len(t, ended, 5)
		require.Equal(t, "2 4", ended[messages[0].key].Attributes["return0"])

		require.Contains(t, a.eval("FetchFails"), "offline")
		for _, m := range a.recordedTasks(1) {
			if m.operation == "e" {
				require.Equal(t, "offline", m.Attributes["exception.message"])
			}
		}

		sdk := strings.Fields(a.eval("InSdkSpan"))
		started := a.recorded("recorded")[0]
		require.Equal(t, []string{started.trace, started.parent}, sdk[:2], "the span of the application must be the parent")
		require.Equal(t, []string{started.trace, started.span, "True"}, sdk[2:], "spans inside the call must be its children")
		require.False(t, started.adopt)

		attached, err := target.AttachLiveAction(a.pid, &config.DynamicActionSpec{Function: "Shop.Calls.Double", Skip: returns("9")}, inOneMinute())
		require.NoError(t, err)
		require.Equal(t, "12", a.eval("Nested(3, -1)"))
		require.Equal(t, "9", a.recorded("recorded")[2].Attributes["return0"], "a span must report the result of an action")
		require.NoError(t, attached.Close())
	})
}

// TestDotnetReload attaches a second OBI after the first one stopped.
func TestDotnetReload(t *testing.T) {
	forEachRuntime(t, func(t *testing.T, a *application) {
		for range 2 {
			action := &config.DynamicActionSpec{Function: "Shop.Calls.Charge", Skip: returns("free")}
			_, err := a.target().AttachLiveAction(a.pid, action, inOneMinute())
			require.NoError(t, err)
			require.Equal(t, "free", a.eval("Charge(1)"))
		}
	})
}

func TestDotnetWithoutAgent(t *testing.T) {
	directory := buildDotnet(t)
	profiler, err := filepath.Abs("../dotnet/embedded/profiler_" + runtime.GOARCH + ".so")
	require.NoError(t, err)
	settings := directory + "/app.runtimeconfig.json"
	content, err := os.ReadFile(settings)
	require.NoError(t, err)
	noHooks := strings.Replace(string(content), `"configProperties": {`, `"configProperties": { "System.StartupHookProvider.IsSupported": false,`, 1)

	for _, test := range []struct {
		name, settings, problem string
		environment             map[string]string
	}{
		{"diagnostics are off", string(content), "diagnostic socket of .NET 8", map[string]string{"DOTNET_EnableDiagnostics": "0"}},
		{"another profiler", string(content), "another .NET profiler is active", map[string]string{
			"CORECLR_ENABLE_PROFILING": "1", "CORECLR_PROFILER": "{cf0d821e-299b-5307-a3d8-b283c03916dd}", "CORECLR_PROFILER_PATH": profiler,
		}},
		{"startup hooks are off", noHooks, "has disabled startup hooks", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(settings, []byte(test.settings), 0o600))
			for name, value := range test.environment {
				t.Setenv(name, value)
			}
			a := start(t, svc.InstrumentableDotnet, "dotnet", directory+"/app.dll")
			_, err := a.target().ResolveLiveSymbols(a.pid, "*")
			require.ErrorContains(t, err, test.problem)
			require.Equal(t, "1 NONE 3", a.eval("Charge(1)"))
		})
	}
}
