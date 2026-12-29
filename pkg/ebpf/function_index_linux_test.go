// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"debug/elf"
	"encoding/hex"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
)

const strippedFixture = `
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) int quote(int units) {
	if (__builtin_expect(units < 0, 0)) {
		perror("units");
		puts("invalid");
		return EXIT_FAILURE;
	}
	return puts("quote") * units;
}
__attribute__((noinline)) void wait_for_input(void) {
	char c;
	while (read(STDIN_FILENO, &c, 1) > 0) {
		quote(c);
	}
}
int main(void) {
	wait_for_input();
	return 0;
}
`

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skip(err)
	}
	output, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
	require.NoError(t, err, string(output))
}

func openELF(t *testing.T, path string) *elf.File {
	t.Helper()
	ef, err := elf.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { ef.Close() })
	return ef
}

// buildStripped returns the paths of the same executable with and without its names.
func buildStripped(t *testing.T) (named, stripped string) {
	t.Helper()
	directory := t.TempDir()
	source := filepath.Join(directory, "shop.c")
	named, stripped = filepath.Join(directory, "named"), filepath.Join(directory, "shop")
	require.NoError(t, os.WriteFile(source, []byte(strippedFixture), 0o600))
	run(t, "gcc", "-g", "-O2", "-freorder-blocks-and-partition", "-Wl,--build-id", "-o", named, source)
	run(t, "strip", "-o", stripped, named)
	return named, stripped
}

func TestStrippedExecutableFunctions(t *testing.T) {
	named, stripped := buildStripped(t)
	symbols, err := readFunctionSymbols(openELF(t, named))
	require.NoError(t, err)
	require.Contains(t, symbols, "quote.cold")

	functions, err := readExecutableFunctions(stripped, openELF(t, stripped))
	require.NoError(t, err)
	locations := slices.Collect(maps.Values(functions))
	for _, name := range []string{"main", "quote", "wait_for_input"} {
		require.Contains(t, locations, symbols[name], name)
	}
	starts := map[uint64]string{}
	for name, location := range functions {
		starts[location.address] = name
	}
	require.NotContains(t, starts, symbols["quote.cold"].address, "a return probe there would crash the process")
	require.NotContains(t, starts, symbols["_start"].address)
	require.Regexp(t, `^shop\+0x[0-9a-f]+$`, starts[symbols["quote"].address])

	details := describeSymbols(openELF(t, stripped), functions, slices.Collect(maps.Keys(functions)))
	require.Contains(t, details.Own, starts[symbols["quote"].address])
}

func TestUnwindTablesListEveryRustFunction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture")
	run(t, "rustc", "-Copt-level=2", "-o", path, filepath.Join("testdata", "liveaction_native", "fixture.rs"))
	ef := openELF(t, path)
	symbols, err := readFunctionSymbols(ef)
	require.NoError(t, err)
	unwound, err := unwindFunctions(ef)
	require.NoError(t, err)
	starts := map[uint64]bool{}
	for _, function := range unwound {
		starts[function.address] = true
	}
	for name, location := range symbols {
		if !toolchainPattern.MatchString(name) && name != "_start" {
			require.True(t, starts[location.address], name)
		}
	}
}

func TestUnwindFunctionsRejectsMalformedTables(t *testing.T) {
	_, stripped := buildStripped(t)
	data, err := os.ReadFile(stripped)
	require.NoError(t, err)
	section := openELF(t, stripped).Section(".eh_frame")
	for i := range section.Size {
		damaged := slices.Clone(data)
		damaged[section.Offset+i] ^= 0xff
		ef, err := elf.NewFile(strings.NewReader(string(damaged)))
		require.NoError(t, err)
		_, _ = unwindFunctions(ef)
	}
}

func TestDebugFileNamesStrippedExecutable(t *testing.T) {
	named, stripped := buildStripped(t)
	// The path has the form of /proc/<pid>/exe, next to the root of the process.
	process := t.TempDir()
	exe := filepath.Join(process, "exe")
	require.NoError(t, os.Symlink(stripped, exe))
	id := hex.EncodeToString(gnuBuildID(openELF(t, stripped)))
	directory := filepath.Join(process, "root", debugFileDirectory, id[:2])
	require.NoError(t, os.MkdirAll(directory, 0o755))
	run(t, "objcopy", "--only-keep-debug", named, filepath.Join(directory, id[2:]+".debug"))

	ef := openELF(t, exe)
	functions, err := readExecutableFunctions(exe, ef)
	require.NoError(t, err)
	require.Contains(t, functions, "wait_for_input")
	withDebugInfo(exe, ef, func(debugInfo *elf.File) {
		details := describeSymbols(debugInfo, functions, slices.Collect(maps.Keys(functions)))
		require.ElementsMatch(t, []string{"main", "quote", "wait_for_input"}, details.Own)
		native, err := resolveNativeFunction(debugInfo, "quote", functions["quote"])
		require.NoError(t, err)
		require.Equal(t, "units", native.args[0].name)
	})
}

func TestResolveLiveAddresses(t *testing.T) {
	named, stripped := buildStripped(t)
	symbols, err := readFunctionSymbols(openELF(t, named))
	require.NoError(t, err)
	command := exec.CommandContext(t.Context(), stripped)
	input, err := command.StdinPipe()
	require.NoError(t, err)
	output, err := command.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, command.Start())
	t.Cleanup(func() {
		input.Close()
		_ = command.Wait()
	})
	// The output shows that the process finished loading its libraries.
	_, err = input.Write(make([]byte, 1000))
	require.NoError(t, err)
	_, err = output.Read(make([]byte, 1))
	require.NoError(t, err)

	pid := app.PID(command.Process.Pid)
	libc := ""
	for file := range (&SymbolCache{}).mappedFiles(pid) {
		if strings.HasPrefix(file, "libc.") || strings.HasPrefix(file, "libc-") {
			libc = file
		}
	}
	if libc == "" {
		t.Skip("the C library has another name")
	}
	libcSymbols, err := readFunctionSymbols(openELF(t, filepath.Join("/proc/self/root", mappedPathOf(t, pid, libc))))
	require.NoError(t, err)

	cache := NewSymbolCache(config.DynamicInstrumentationConfig{SymbolCacheEntries: 4, SymbolCacheBytes: 1 << 26, MaxCachedBinaryBytes: 1 << 24})
	names := cache.ResolveLiveAddresses(pid, []config.DynamicCodeAddress{
		{File: "shop", Address: symbols["quote"].address + 1},
		{File: libc, Address: libcSymbols["usleep"].address + 1},
		{File: "shop", Address: 1},
		{File: "missing.so", Address: symbols["quote"].address},
	})
	require.Regexp(t, `^shop\+0x`, names[0])
	require.Equal(t, []string{"usleep", "", ""}, names[1:])
	listed, err := cache.ResolveLiveSymbols(pid, names[0])
	require.NoError(t, err, "rules can use the name")
	require.Equal(t, names[:1], listed)
}

func mappedPathOf(t *testing.T, pid app.PID, file string) string {
	t.Helper()
	maps, err := processMaps(pid)
	require.NoError(t, err)
	for _, m := range maps {
		if filepath.Base(m.Pathname) == file {
			return m.Pathname
		}
	}
	t.Fatal("not mapped")
	return ""
}

func TestFunctionIndex(t *testing.T) {
	index := newFunctionIndex(map[string]functionLocation{
		"__recv": {address: 0x100, size: 0x10}, "recv": {address: 0x100, size: 0x10},
		"asm": {address: 0x200}, "quote.cold": {address: 0x300, size: 8},
	})
	for address, name := range map[uint64]string{0xff: "", 0x100: "recv", 0x10f: "recv", 0x110: "", 0x2ff: "asm", 0x301: "quote", 0x308: ""} {
		require.Equal(t, name, index.at(address), "%#x", address)
	}
}
