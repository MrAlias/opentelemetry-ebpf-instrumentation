// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
)

// forEachLiveNative runs the binaries of OBI_NATIVE_ACTION_TEST_BINARIES whose names
// start with prefix, or builds them when the variable is not set.
func forEachLiveNative(t *testing.T, prefix string, compilers []nativeCompiler, test func(*nativeLive)) {
	directory := os.Getenv("OBI_NATIVE_ACTION_TEST_BINARIES")
	if directory == "" {
		forEachNativeFixture(t, compilers, func(f *nativeFixture) { runLiveNative(f.t, f.path, test) })
		return
	}
	binaries, err := filepath.Glob(filepath.Join(directory, prefix+"*"))
	require.NoError(t, err)
	require.NotEmpty(t, binaries)
	for _, binary := range binaries {
		t.Run(filepath.Base(binary), func(t *testing.T) { runLiveNative(t, binary, test) })
	}
}

type nativeLive struct {
	*actionProcess
	fixture *nativeFixture
}

func runLiveNative(t *testing.T, path string, test func(*nativeLive)) {
	process := startActionBinary(t, path)
	symbols := map[string]functionLocation{}
	names, err := process.tracer.ResolveLiveSymbols(process.pid, "*")
	require.NoError(t, err)
	for _, name := range names {
		symbols[name] = functionLocation{}
	}
	test(&nativeLive{actionProcess: process, fixture: &nativeFixture{t: t, symbols: symbols}})
}

func (p *nativeLive) attachTo(function string, action config.DynamicActionSpec) *dynaction.Action {
	action.Function = p.fixture.symbol(function)
	return p.attach(action, time.Minute)
}

func whenArg(arg, value string) []config.DynamicActionCondition {
	return []config.DynamicActionCondition{{Arg: arg, Value: value}}
}

func skipReturning(values ...string) *config.DynamicActionSkip {
	return &config.DynamicActionSkip{Returns: values}
}

func TestLiveNativeActionC(t *testing.T) {
	forEachLiveNative(t, "c-", cCompilers, func(p *nativeLive) {
		original := p.call("FROG20")
		require.Contains(p.t, original, "discount=800 fetch=5309 lookup=found ")
		require.Contains(p.t, original, " tail=2 executed=104 ")

		discount := p.attachTo("discount", config.DynamicActionSpec{When: whenArg("arg0", "FROG20"), Skip: skipReturning("arg1")})
		require.Contains(p.t, p.call("FROG20"), "discount=1000 ")
		require.Contains(p.t, p.call("FROG2"), "discount=800 ")
		require.Contains(p.t, p.call("FROG200"), "discount=800 ")
		_, matched, err := discount.Counts()
		require.NoError(p.t, err)
		require.Equal(p.t, uint64(1), matched)
		require.NoError(p.t, discount.Close())

		fetch := p.attachTo("fetch", config.DynamicActionSpec{
			When: []config.DynamicActionCondition{
				{Arg: "arg2", Value: "true"}, {Arg: "arg3", Op: config.DynamicActionGreaterThan, Value: "199"}, {Arg: "arg4", Value: "7"},
			},
			Skip: skipReturning("-12"),
		})
		lookup := p.attachTo("lookup", config.DynamicActionSpec{When: whenArg("arg0", "FROG20"), Skip: skipReturning("zero")})
		notify := p.attachTo("notify", config.DynamicActionSpec{Skip: skipReturning()})
		result := p.call("FROG20")
		require.Contains(p.t, result, "fetch=-12 lookup=(null) ")
		require.Contains(p.t, result, "executed=2 ", "only the two calls of discount run")
		require.NoError(p.t, fetch.Close())
		require.NoError(p.t, lookup.Close())
		require.NoError(p.t, notify.Close())

		tail := p.attachTo("tail", config.DynamicActionSpec{Skip: skipReturning("77")})
		require.Contains(p.t, p.call("FROG20"), " tail=77 ", "the function can end in a jump")
		require.NoError(p.t, tail.Close())
		tail = p.attachTo("tail", config.DynamicActionSpec{SetArgs: map[string]string{"arg0": "40"}})
		require.Contains(p.t, p.call("FROG20"), " tail=41 ")
		require.NoError(p.t, tail.Close())

		require.Equal(p.t, original, p.call("FROG20"))
	})
}

func TestLiveNativeActionCpp(t *testing.T) {
	forEachLiveNative(t, "cpp-", cppCompilers, func(p *nativeLive) {
		original := p.call("FROG20")
		require.Equal(p.t, "RESULT discount=800 allowed=1 describe=cart 7", original)

		discount := p.attachTo("4Cart8discount", config.DynamicActionSpec{When: whenArg("arg1", "FROG20"), Skip: skipReturning("999")})
		allowed := p.attachTo("4Cart7allowed", config.DynamicActionSpec{Skip: skipReturning("false")})
		require.Equal(p.t, "RESULT discount=999 allowed=0 describe=cart 7", p.call("FROG20"))
		long := "a coupon that does not fit in the string object"
		require.Equal(p.t, "RESULT discount=1000 allowed=0 describe=cart 7", p.call(long))
		require.NoError(p.t, discount.Close())
		require.NoError(p.t, allowed.Close())

		discount = p.attachTo("4Cart8discount", config.DynamicActionSpec{When: whenArg("arg1", long), Skip: skipReturning("5")})
		require.Contains(p.t, p.call(long), "discount=5 ")
		require.NoError(p.t, discount.Close())
		require.Equal(p.t, original, p.call("FROG20"))
	})
}

func TestLiveNativeActionRust(t *testing.T) {
	forEachLiveNative(t, "rs-", rustCompilers, func(p *nativeLive) {
		original := p.call("FROG20")
		require.Equal(p.t, `RESULT discount=800 find=Some("second") label="FROG20" parse=Ok(12) choose=false,true audit=5`, original)

		actions := []*dynaction.Action{
			p.attachTo("4Cart8discount", config.DynamicActionSpec{When: whenArg("arg1", "FROG20"), Skip: skipReturning("arg2")}),
			p.attachTo("fixture4find", config.DynamicActionSpec{Skip: skipReturning("zero")}),
			p.attachTo("fixture5label", config.DynamicActionSpec{Skip: skipReturning("arg1")}),
			p.attachTo("fixture6choose", config.DynamicActionSpec{Skip: skipReturning("true")}),
			p.attachTo("fixture5audit", config.DynamicActionSpec{SetArgs: map[string]string{"arg1": "8"}}),
		}
		require.Equal(p.t, `RESULT discount=10 find=None label="short" parse=Ok(12) choose=true,true audit=8`, p.call("FROG20"))
		require.Contains(p.t, p.call("OTHER"), "discount=1000 ")
		require.NoError(p.t, actions[2].Close())
		empty := p.attachTo("fixture5label", config.DynamicActionSpec{Skip: skipReturning("zero")})
		require.Contains(p.t, p.call("FROG20"), `label="" `)
		require.NoError(p.t, empty.Close())
		for _, action := range append(actions[:2], actions[3:]...) {
			require.NoError(p.t, action.Close())
		}
		require.Equal(p.t, original, p.call("FROG20"))
	})
}
