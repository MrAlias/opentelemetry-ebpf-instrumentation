// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/dwarf"
	"debug/elf"
	"regexp"
	"slices"
	"strings"

	"github.com/ianlancetaylor/demangle"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
)

// maxDebugInfoBytes bounds the time to list functions. About 30 MB take a second.
const maxDebugInfoBytes = 128 << 20

// librarySourcePaths are parts of the paths where toolchains and package managers keep the
// source code of libraries.
var librarySourcePaths = []string{
	"/rustc/", "/rust/deps/", "/rustlib/src/", "/cargo/registry/", "/.cargo/registry/", "/registry/src/", "/git/checkouts/",
	"/usr/include/", "/usr/local/include/", "/usr/lib/", "/usr/lib64/",
	"/vcpkg_installed/", "/.conan/", "/.conan2/", "/_deps/", "/third_party/", "/vendor/",
}

// rustRuntimeCrates are the Rust standard library and the crates that are linked into it.
var rustRuntimeCrates = []string{
	"__rustc", "addr2line", "adler2", "alloc", "cfg_if", "compiler_builtins", "core", "gimli", "hashbrown", "memchr", "miniz_oxide",
	"object", "panic_abort", "panic_unwind", "proc_macro", "rustc_demangle", "std", "std_detect", "unwind",
}

// DescribeLiveSymbols returns readable names of the C, C++, and Rust functions, and tells which
// ones belong to the application.
func (c *SymbolCache) DescribeLiveSymbols(pid app.PID, symbols []string) config.DynamicSymbolDetails {
	path, _, err := resolveExePath(pid)
	if err != nil {
		return config.DynamicSymbolDetails{}
	}
	ef, err := elf.Open(path)
	if err != nil {
		return config.DynamicSymbolDetails{}
	}
	defer ef.Close()
	if DetectFunctionLang(ef) == FunctionLangGo {
		return config.DynamicSymbolDetails{}
	}
	locations, err := c.symbols(path, ef)
	if err != nil {
		return config.DynamicSymbolDetails{}
	}
	var details config.DynamicSymbolDetails
	withDebugInfo(path, ef, func(debugInfo *elf.File) { details = describeSymbols(debugInfo, locations, symbols) })
	details.Stripped = slices.ContainsFunc(symbols, unnamedFunctionPattern.MatchString)
	return details
}

func (pt *ProcessTracer) DescribeLiveSymbols(pid app.PID, symbols []string) config.DynamicSymbolDetails {
	return pt.symbols.DescribeLiveSymbols(pid, symbols)
}

func describeSymbols(ef *elf.File, locations map[string]functionLocation, symbols []string) config.DynamicSymbolDetails {
	details := config.DynamicSymbolDetails{Names: readableNames(symbols), Own: []string{}}
	sources := readFunctionSources(ef)
	crates := applicationCrates(details.Names)
	for _, symbol := range symbols {
		source := sources.of(locations[symbol].address)
		library := source == sourceLibrary || splitPartPattern.MatchString(symbol)
		if source == sourceUnknown {
			// Toolchains link their own objects without debug information.
			library = !unnamedFunctionPattern.MatchString(symbol) && libraryByName(symbol, details.Names[symbol], crates, sources.hasApplication)
		}
		if !library {
			details.Own = append(details.Own, symbol)
		}
	}
	return details
}

// readableNames leaves out the parameters unless they tell two functions apart.
func readableNames(symbols []string) map[string]string {
	names := map[string]string{}
	uses := map[string]int{}
	for _, symbol := range symbols {
		if name, err := demangle.ToString(symbol, demangle.NoParams, demangle.NoClones); err == nil && name != symbol {
			// The suffix tells a split part from the function that it belongs to.
			name += splitPartPattern.FindString(symbol)
			names[symbol] = name
			uses[name]++
		}
	}
	for symbol, name := range names {
		if uses[name] > 1 {
			if full, err := demangle.ToString(symbol); err == nil {
				names[symbol] = full
			}
		}
	}
	return names
}

type functionSource uint8

const (
	sourceUnknown functionSource = iota
	sourceApplication
	sourceLibrary
)

// nativeSubprogram is the part of a function's debug information that tells where its source is.
type nativeSubprogram struct {
	// origin is the declaration that this entry completes, or 0.
	origin dwarf.Offset
	source functionSource
}

type functionSources struct {
	subprograms    map[dwarf.Offset]nativeSubprogram
	starts         map[uint64]dwarf.Offset
	hasApplication bool
}

func (s *functionSources) of(address uint64) functionSource {
	const maxLength = 4
	offset := s.starts[address]
	for range maxLength {
		subprogram, found := s.subprograms[offset]
		if !found || subprogram.source != sourceUnknown {
			return subprogram.source
		}
		offset = subprogram.origin
	}
	return sourceUnknown
}

func readFunctionSources(ef *elf.File) *functionSources {
	sources := &functionSources{subprograms: map[dwarf.Offset]nativeSubprogram{}, starts: map[uint64]dwarf.Offset{}}
	if section := ef.Section(".debug_info"); section == nil || section.Size > maxDebugInfoBytes {
		return sources
	}
	data, err := ef.DWARF()
	if err != nil {
		return sources
	}
	var files []functionSource
	reader := data.Reader()
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			break
		}
		switch entry.Tag {
		case dwarf.TagCompileUnit:
			files = readFileSources(data, entry)
		case dwarf.TagSubprogram:
			sources.add(data, entry, files)
		}
	}
	for address := range sources.starts {
		if sources.of(address) == sourceApplication {
			sources.hasApplication = true
			break
		}
	}
	return sources
}

func (s *functionSources) add(data *dwarf.Data, entry *dwarf.Entry, files []functionSource) {
	subprogram := nativeSubprogram{}
	if file, ok := entry.Val(dwarf.AttrDeclFile).(int64); ok && file >= 0 && int(file) < len(files) {
		subprogram.source = files[file]
	}
	if origin, ok := entry.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok {
		subprogram.origin = origin
	} else if declaration, ok := entry.Val(dwarf.AttrSpecification).(dwarf.Offset); ok {
		subprogram.origin = declaration
	}
	s.subprograms[entry.Offset] = subprogram
	// A function that the compiler splits has several ranges and no single start.
	ranges, err := data.Ranges(entry)
	if err != nil {
		return
	}
	for _, addresses := range ranges {
		if addresses[0] != 0 {
			s.starts[addresses[0]] = entry.Offset
		}
	}
}

func readFileSources(data *dwarf.Data, unit *dwarf.Entry) []functionSource {
	lines, err := data.LineReader(unit)
	if err != nil || lines == nil {
		return nil
	}
	files := lines.Files()
	sources := make([]functionSource, len(files))
	for i, file := range files {
		switch {
		case file == nil:
		case isLibrarySource(file.Name):
			sources[i] = sourceLibrary
		default:
			sources[i] = sourceApplication
		}
	}
	return sources
}

func isLibrarySource(path string) bool {
	return slices.ContainsFunc(librarySourcePaths, func(part string) bool { return strings.Contains(path, part) })
}

var (
	rustSymbolPattern = regexp.MustCompile(`^_R|^_ZN.*17h[0-9a-f]{16}E`)
	// rustCratePattern finds the crate of a function, or of the type that a method belongs to.
	rustCratePattern = regexp.MustCompile(`^[<&*\[(]*(?:(?:mut|const|dyn) )*(\w+)::`)
	// cppRuntimePattern skips the result type, which the names of templates include.
	cppRuntimePattern = regexp.MustCompile(`^(?:.* )?(?:std|__gnu_cxx|__cxxabiv1)::|^operator (?:new|delete)`)
	// splitPartPattern matches the rarely used part of a function, which is not called on its own.
	splitPartPattern = regexp.MustCompile(`\.cold(?:\.\d+)?$`)
	// toolchainPattern matches functions that compilers and linkers add to every executable.
	toolchainPattern = regexp.MustCompile(`^(?:__.*|_init|_fini|_dl_relocate_static_pie|frame_dummy|(?:de)?register_tm_clones)$`)
)

func rustCrate(name string) string {
	if match := rustCratePattern.FindStringSubmatch(name); match != nil {
		return match[1]
	}
	return ""
}

// applicationCrates returns the crates with a main function. A package's library crate has
// the same name by default.
func applicationCrates(names map[string]string) []string {
	var crates []string
	for symbol, name := range names {
		if crate, found := strings.CutSuffix(name, "::main"); found && rustSymbolPattern.MatchString(symbol) && !strings.Contains(crate, "::") {
			crates = append(crates, crate)
		}
	}
	return crates
}

func libraryByName(symbol, name string, crates []string, othersHaveSource bool) bool {
	if !rustSymbolPattern.MatchString(symbol) {
		return othersHaveSource || len(crates) > 0 || isNativeRuntimeFunction(symbol) ||
			toolchainPattern.MatchString(symbol) || cppRuntimePattern.MatchString(name)
	}
	crate := rustCrate(name)
	if len(crates) == 0 {
		return slices.Contains(rustRuntimeCrates, crate)
	}
	return !slices.Contains(crates, crate)
}
