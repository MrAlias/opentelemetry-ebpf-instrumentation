// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"debug/elf"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/config"
)

type nativeCompiler struct {
	name   string
	source string
	flags  []string
}

var (
	cCompilers = []nativeCompiler{
		{"gcc", "fixture.c", []string{"-g", "-O0"}},
		{"gcc", "fixture.c", []string{"-g", "-O2"}},
		{"clang", "fixture.c", []string{"-g", "-O0"}},
		{"clang", "fixture.c", []string{"-g", "-O2"}},
	}
	cppCompilers = []nativeCompiler{
		{"g++", "fixture.cpp", []string{"-g", "-O0"}},
		{"g++", "fixture.cpp", []string{"-g", "-O2"}},
		{"clang++", "fixture.cpp", []string{"-g", "-O2"}},
	}
	rustCompilers = []nativeCompiler{
		{"rustc", "fixture.rs", []string{"-g", "-Copt-level=0"}}, {"rustc", "fixture.rs", []string{"-g", "-Copt-level=3"}},
	}
)

type nativeFixture struct {
	t    *testing.T
	path string
	ef   *elf.File
	// symbols maps the end of a symbol, such as "discount", to its location.
	symbols map[string]functionLocation
}

func forEachNativeFixture(t *testing.T, compilers []nativeCompiler, test func(*nativeFixture)) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the expected registers are those of amd64")
	}
	for _, compiler := range compilers {
		t.Run(compiler.name+compiler.flags[len(compiler.flags)-1], func(t *testing.T) {
			if _, err := exec.LookPath(compiler.name); err != nil {
				t.Skip(err)
			}
			path := filepath.Join(t.TempDir(), "fixture")
			arguments := append([]string{"-o", path, filepath.Join("testdata", "liveaction_native", compiler.source)}, compiler.flags...)
			output, err := exec.CommandContext(t.Context(), compiler.name, arguments...).CombinedOutput()
			require.NoError(t, err, string(output))
			ef, err := elf.Open(path)
			require.NoError(t, err)
			t.Cleanup(func() { ef.Close() })
			symbols, err := readFunctionSymbols(ef)
			require.NoError(t, err)
			test(&nativeFixture{t: t, path: path, ef: ef, symbols: symbols})
		})
	}
}

// symbol finds the mangled name that contains part.
func (f *nativeFixture) symbol(part string) string {
	if _, ok := f.symbols[part]; ok {
		return part
	}
	var found []string
	for name := range f.symbols {
		if strings.Contains(name, part) && !strings.Contains(name, ".cold") && !strings.Contains(name, "NCNv") {
			found = append(found, name)
		}
	}
	require.Len(f.t, found, 1, part)
	return found[0]
}

func (f *nativeFixture) function(part string) *nativeFunction {
	name := f.symbol(part)
	function, err := resolveNativeFunction(f.ef, name, f.symbols[name])
	require.NoError(f.t, err)
	return function
}

func nativeText(values []registerValue) string {
	var text []string
	for i := range values {
		kind := string(valueKind(values[i].typ.Kind))
		if values[i].opaque != "" {
			kind = "opaque"
		}
		text = append(text, fmt.Sprintf("%s %d %v", kind, 8*values[i].typ.Size, values[i].registers))
	}
	return strings.Join(text, ", ")
}

func (f *nativeFixture) requireSignature(part, args, results string) {
	f.t.Helper()
	function := f.function(part)
	require.NoError(f.t, function.refusal, part)
	require.Equal(f.t, args, nativeText(function.args), part)
	require.Equal(f.t, results, nativeText(function.results), part)
}

func TestNativeActionSignaturesC(t *testing.T) {
	forEachNativeFixture(t, cCompilers, func(f *nativeFixture) {
		f.requireSignature("discount", "string 64 [3], int 64 [4]", "int 64 [0]")
		f.requireSignature("fetch", "int 32 [3], float 64 [], bool 8 [4], uint 8 [9], uint 32 [2]", "int 32 [0]")
		f.requireSignature("notify", "string 64 [3]", "")
		f.requireSignature("make_large", "int 64 [4], int 64 [9]", "opaque 256 []")
		f.requireSignature("after_struct", "opaque 128 [], opaque 64 []", "int 64 [0]")
		require.ErrorContains(t, f.function("fail").refusal, "never returns")
		require.Contains(t, f.function("discount").source, "fixture.c:")
	})
}

func TestNativeActionSignaturesCpp(t *testing.T) {
	forEachNativeFixture(t, cppCompilers, func(f *nativeFixture) {
		f.requireSignature("4Cart8discount", "nilable 64 [3], string 64 [4], int 64 [9]", "int 64 [0]")
		f.requireSignature("4Cart8describe", "nilable 64 [4], int 32 [9]", "opaque 256 [0]")
	})
}

func TestNativeActionSignaturesRust(t *testing.T) {
	forEachNativeFixture(t, rustCompilers, func(f *nativeFixture) {
		f.requireSignature("4Cart8discount", "nilable 64 [3], string 128 [4 9], int 64 [2]", "int 64 [0]")
		f.requireSignature("fixture4find", "opaque 128 [3 4], uint 64 [9]", "nilable 64 [0]")
		f.requireSignature("fixture5label", "string 128 [3 4], string 128 [9 2]", "string 128 [0 9]")
		f.requireSignature("fixture6choose", "opaque 8 [3], bool 8 [4]", "bool 8 [0]")
		f.requireSignature("fixture5audit", "nilable 64 [3], uint 32 [4]", "")
	})
}

func TestNativeActionRejectsUnsafeDefinitions(t *testing.T) {
	skip := func(returns ...string) config.DynamicActionSpec {
		return config.DynamicActionSpec{Skip: &config.DynamicActionSkip{Returns: returns}}
	}
	set := func(name, value string) config.DynamicActionSpec {
		return config.DynamicActionSpec{SetArgs: map[string]string{name: value}}
	}
	for _, test := range []struct {
		compilers []nativeCompiler
		function  string
		action    config.DynamicActionSpec
		message   string
	}{
		{cCompilers, "make_large", skip("zero"), "cannot be skipped"},
		{cCompilers, "ratio", skip("1"), "floating-point"},
		{cCompilers, "lookup", skip("text"), "only accepts"},
		{cCompilers, "after_struct", set("arg1", "1"), "registers are not known"},
		{cppCompilers, "4Cart8discount", set("arg1", "zero"), "has no zero value"},
		{rustCompilers, "4Cart8discount", set("arg0", "zero"), "has no zero value"},
		{rustCompilers, "fixture6choose", set("arg0", "1"), "not every number is a valid Mode"},
	} {
		forEachNativeFixture(t, test.compilers[:1], func(f *nativeFixture) {
			_, err := f.function(test.function).compile(&test.action)
			require.ErrorContains(f.t, err, test.message)
		})
	}
}

func TestNativeActionRejectsInlinedFunctions(t *testing.T) {
	forEachNativeFixture(t, []nativeCompiler{{"gcc", "fixture.c", []string{"-g", "-O2"}}}, func(f *nativeFixture) {
		require.ErrorContains(t, f.function("inlined").refusal, "inlined or cloned")
	})
}

func TestNativeActionKeepsRegistersThatCallersReuse(t *testing.T) {
	forEachNativeFixture(t, cCompilers[:2], func(f *nativeFixture) {
		optimized := strings.HasSuffix(f.t.Name(), "-O2")
		keeps := f.function("keeps_register")
		err := keeps.checkReplacedArguments(f.ef, f.symbols["keeps_register"], map[string]string{"arg0": "1"})
		if optimized {
			require.ErrorContains(f.t, err, "-fipa-ra")
		} else {
			require.NoError(f.t, err)
		}
		overwrites := f.function("tail")
		require.NoError(f.t, overwrites.checkReplacedArguments(f.ef, f.symbols["tail"], map[string]string{"arg0": "1"}))
	})
}

func TestNativeActionNeedsDebugInformation(t *testing.T) {
	forEachNativeFixture(t, []nativeCompiler{{"gcc", "fixture.c", []string{"-O2"}}}, func(f *nativeFixture) {
		_, err := resolveNativeFunction(f.ef, "discount", f.symbols["discount"])
		require.ErrorContains(f.t, err, "no debug information")
	})
}

func TestNativeActionReturnInstruction(t *testing.T) {
	forEachNativeFixture(t, cCompilers, func(f *nativeFixture) {
		for _, name := range []string{"discount", "tail"} {
			address, err := returnInstruction(f.ef, f.symbols[name], f.symbols)
			require.NoError(f.t, err)
			code := make([]byte, 1)
			_, err = elfReadFunctionBytes(f.ef, address, code)
			require.NoError(f.t, err)
			require.Equal(f.t, byte(0xc3), code[0], name)
		}
	})
}
