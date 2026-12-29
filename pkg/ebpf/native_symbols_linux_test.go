// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"debug/elf"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDescribeSymbolsFindsOwnFunctions(t *testing.T) {
	for _, compilers := range [][]nativeCompiler{cCompilers, cppCompilers, rustCompilers} {
		forEachNativeFixture(t, compilers, func(f *nativeFixture) {
			details := describeSymbols(f.ef, f.symbols, slices.Collect(maps.Keys(f.symbols)))
			require.Contains(t, details.Own, f.symbol("discount"))
			require.NotContains(t, details.Own, "_start")
			for _, symbol := range details.Own {
				require.NotRegexp(t, `^<*(std|core|alloc|gimli)::`, details.Names[symbol])
			}
		})
	}
}

func TestDescribeSymbolsWithoutDebugInfo(t *testing.T) {
	if _, err := exec.LookPath("rustc"); err != nil {
		t.Skip(err)
	}
	path := filepath.Join(t.TempDir(), "fixture")
	output, err := exec.CommandContext(t.Context(), "rustc", "-Copt-level=0", "-o", path, filepath.Join("testdata", "liveaction_native", "fixture.rs")).CombinedOutput()
	require.NoError(t, err, string(output))
	ef, err := elf.Open(path)
	require.NoError(t, err)
	defer ef.Close()
	symbols, err := readFunctionSymbols(ef)
	require.NoError(t, err)
	details := describeSymbols(ef, symbols, slices.Collect(maps.Keys(symbols)))
	require.NotEmpty(t, details.Own)
	for _, symbol := range details.Own {
		require.Equal(t, "fixture", rustCrate(details.Names[symbol]))
	}
}

func TestDescribeSymbolsFindsSplitFunctions(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip(err)
	}
	const source = `
#include <stdio.h>
#include <stdlib.h>
__attribute__((noinline)) int quote(int units) {
	if (__builtin_expect(units < 0, 0)) {
		perror("units");
		puts("invalid");
		return EXIT_FAILURE;
	}
	return puts("quote") * units;
}
int main(int argc, char **argv) { return quote(argc); }
`
	directory := t.TempDir()
	sourcePath, path := filepath.Join(directory, "split.c"), filepath.Join(directory, "split")
	require.NoError(t, os.WriteFile(sourcePath, []byte(source), 0o600))
	output, err := exec.CommandContext(t.Context(), "gcc", "-g", "-O2", "-freorder-blocks-and-partition", "-o", path, sourcePath).CombinedOutput()
	require.NoError(t, err, string(output))
	ef, err := elf.Open(path)
	require.NoError(t, err)
	defer ef.Close()
	symbols, err := readFunctionSymbols(ef)
	require.NoError(t, err)
	require.Contains(t, symbols, "quote.cold")
	details := describeSymbols(ef, symbols, slices.Collect(maps.Keys(symbols)))
	require.ElementsMatch(t, []string{"main", "quote"}, details.Own)
}

func TestReadableNames(t *testing.T) {
	names := readableNames([]string{
		"_RNvNtCslr51Ah69qsD_5fraud7scoring10risk_score", "_ZN5fraud5serve17h0123456789abcdefE",
		"_ZN4shop5quoteEi", "_ZN4shop5quoteEl", "_ZN4shop3taxEl", "_ZN4shop3taxEl.cold", "main",
	})
	require.Equal(t, map[string]string{
		"_RNvNtCslr51Ah69qsD_5fraud7scoring10risk_score": "fraud::scoring::risk_score",
		"_ZN5fraud5serve17h0123456789abcdefE":            "fraud::serve",
		"_ZN4shop5quoteEi":                               "shop::quote(int)",
		"_ZN4shop5quoteEl":                               "shop::quote(long)",
		"_ZN4shop3taxEl":                                 "shop::tax",
		"_ZN4shop3taxEl.cold":                            "shop::tax.cold",
	}, names)
}
