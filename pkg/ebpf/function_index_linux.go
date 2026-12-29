// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"cmp"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ianlancetaylor/demangle"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
)

// unnamedFunctionPattern matches the labels of functions without a name, such as fraud+0x1a40.
// The number is the address that tools such as objdump and addr2line show and take.
var unnamedFunctionPattern = regexp.MustCompile(`\+0x[0-9a-f]+$`)

const (
	deletedExecutableSuffix = " (deleted)"
	// symbolVersionSeparator precedes the version in names such as recv@@GLIBC_2.2.5.
	symbolVersionSeparator = "@"
)

// readExecutableFunctions also finds the functions of stripped C, C++, and Rust executables.
func readExecutableFunctions(path string, ef *elf.File) (map[string]functionLocation, error) {
	functions, err := readFunctionSymbols(ef)
	if ef.Section(".symtab") != nil || DetectFunctionLang(ef) == FunctionLangGo {
		return functions, err
	}
	// The symbols that a stripped executable exports are only a small part of its functions.
	if functions == nil {
		functions = map[string]functionLocation{}
	}
	if debugFile := openDebugFile(path, ef); debugFile != nil {
		defer debugFile.Close()
		if named, err := readFunctionSymbols(debugFile); err == nil {
			return named, nil
		}
	}
	unnamed, unwindErr := unwindFunctions(ef)
	if len(unnamed) == 0 && len(functions) == 0 {
		return nil, errors.Join(err, unwindErr)
	}
	named := make(map[uint64]bool, len(functions))
	for _, location := range functions {
		named[location.address] = true
	}
	file := mappedFileName(path)
	for _, location := range unnamed {
		if !named[location.address] {
			functions[fmt.Sprintf("%s+%#x", file, location.address)] = location
		}
	}
	return functions, nil
}

func mappedFileName(path string) string {
	if target, err := os.Readlink(path); err == nil {
		path = strings.TrimSuffix(target, deletedExecutableSuffix)
	}
	return filepath.Base(path)
}

type indexedFunction struct {
	functionLocation
	name string
}

// functionIndex has one name for each address, sorted by address.
type functionIndex []indexedFunction

func newFunctionIndex(functions map[string]functionLocation) functionIndex {
	index := make(functionIndex, 0, len(functions))
	for name, location := range functions {
		index = append(index, indexedFunction{location, name})
	}
	slices.SortFunc(index, func(a, b indexedFunction) int {
		return cmp.Or(
			cmp.Compare(a.address, b.address),
			cmp.Compare(internalAliasRank(a.name), internalAliasRank(b.name)),
			cmp.Compare(len(a.name), len(b.name)),
			cmp.Compare(a.name, b.name),
		)
	})
	return slices.CompactFunc(index, func(a, b indexedFunction) bool { return a.address == b.address })
}

// internalAliasRank prefers names such as recv over aliases such as __recv.
func internalAliasRank(name string) int {
	if strings.HasPrefix(name, "__") {
		return 1
	}
	return 0
}

func (index functionIndex) at(address uint64) string {
	position, exact := slices.BinarySearchFunc(index, address, func(f indexedFunction, target uint64) int {
		return cmp.Compare(f.address, target)
	})
	if !exact {
		position--
	}
	if position < 0 {
		return ""
	}
	function := index[position]
	// Functions written in assembly can lack a size.
	if function.size != 0 && address-function.address >= function.size {
		return ""
	}
	return splitPartPattern.ReplaceAllString(function.name, "")
}

// ResolveLiveAddresses names the functions that contain the addresses, which are the ones in the
// ELF files that the process maps. Names in the executable are the symbols that rules use, and
// the ones in libraries are readable. Unknown addresses have an empty name.
func (c *SymbolCache) ResolveLiveAddresses(pid app.PID, addresses []config.DynamicCodeAddress) []string {
	names := make([]string, len(addresses))
	paths := c.mappedFiles(pid)
	indexes := map[string]functionIndex{}
	for i, address := range addresses {
		index, known := indexes[address.File]
		if !known {
			index = c.fileIndex(paths[address.File])
			indexes[address.File] = index
		}
		names[i] = index.at(address.Address)
		if paths[address.File] != executablePath(pid) {
			name, _, _ := strings.Cut(names[i], symbolVersionSeparator)
			names[i] = demangle.Filter(name, demangle.NoParams, demangle.NoClones)
		}
	}
	return names
}

func (pt *ProcessTracer) ResolveLiveAddresses(pid app.PID, addresses []config.DynamicCodeAddress) []string {
	return pt.symbols.ResolveLiveAddresses(pid, addresses)
}

func executablePath(pid app.PID) string { return fmt.Sprintf("/proc/%d/exe", pid) }

// mappedFiles returns where OBI finds the files that the process executes, by their base names.
func (*SymbolCache) mappedFiles(pid app.PID) map[string]string {
	paths := map[string]string{}
	maps, err := processMaps(pid)
	if err != nil {
		return paths
	}
	for _, m := range maps {
		if m.Perms != nil && m.Perms.Execute && strings.HasPrefix(m.Pathname, "/") {
			paths[filepath.Base(m.Pathname)] = filepath.Join(fmt.Sprintf("/proc/%d/root", pid), m.Pathname)
		}
	}
	paths[mappedFileName(executablePath(pid))] = executablePath(pid)
	return paths
}

func (c *SymbolCache) fileIndex(path string) functionIndex {
	if path == "" {
		return nil
	}
	ef, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer ef.Close()
	symbols, err := c.load(path, ef)
	if err != nil {
		return nil
	}
	return symbols.index
}
