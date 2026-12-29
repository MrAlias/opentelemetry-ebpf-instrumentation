// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	scopeApplication = "application"
	scopeDependency  = "dependency"
	scopeRuntime     = "runtime"
	scopeAll         = "all"
)

var (
	goRuntimePrefixes = []string{
		"bufio.", "bytes.", "cmp.", "context.", "crypto.", "crypto/", "database/", "embed.", "encoding.", "encoding/",
		"errors.", "expvar.", "flag.", "fmt.", "go:", "gosave_", "hash.", "hash/", "html.", "html/", "internal/", "io.", "io/",
		"iter.", "log.", "log/", "maps.", "math.", "math/", "mime.", "mime/", "net.", "net/", "os.", "os/", "path.", "path/",
		"reflect.", "regexp.", "regexp/", "runtime.", "runtime/", "slices.", "sort.", "strconv.", "strings.", "sync.",
		"sync/", "syscall.", "text/", "time.", "type:", "unicode.", "unicode/", "unique.", "vendor/", "weak.", "_rt0_",
	}
	javaRuntimePrefixes    = []string{"java.", "javax.", "jdk.", "sun.", "com.sun.", "net.bytebuddy.", "io.opentelemetry."}
	javaDependencyPrefixes = []string{
		"ch.qos.logback.", "com.fasterxml.", "com.google.", "io.grpc.", "io.netty.", "jakarta.", "kotlin.", "kotlinx.",
		"okhttp3.", "okio.", "org.apache.", "org.eclipse.", "org.hibernate.", "org.jboss.", "org.slf4j.", "org.springframework.",
	}
	dotnetRuntimePrefixes    = []string{"System.", "Microsoft.", "OpenTelemetry."}
	dotnetDependencyPrefixes = []string{
		"Amazon.", "AutoMapper.", "Azure.", "Castle.", "Confluent.", "Dapper.", "FluentValidation.", "Google.", "Grpc.",
		"MassTransit.", "MediatR.", "MongoDB.", "MySql.", "MySqlConnector.", "NLog.", "Newtonsoft.", "Npgsql.", "Polly.",
		"RabbitMQ.", "Serilog.", "StackExchange.", "Swashbuckle.",
	}
)

// nativeRuntimePrefixes are the mangled C++ and Rust standard libraries.
var nativeRuntimePrefixes = []string{
	"_ZNSt", "_ZNKSt", "_ZSt", "_ZN9__gnu_cxx", "_ZN3std", "_ZN4core", "_ZN5alloc",
}

// rustRuntimeCrates are the Rust standard library and the crates that are linked into it.
var rustRuntimeCrates = []string{
	"__rustc", "addr2line", "adler2", "alloc", "cfg_if", "compiler_builtins", "core", "gimli", "hashbrown", "memchr", "miniz_oxide",
	"object", "panic_abort", "panic_unwind", "proc_macro", "rustc_demangle", "std", "std_detect", "unwind",
}

// rustCratePattern finds the first crate of a v0 mangled name, which is the one that defines
// the function or the type of a method. It skips the tags for namespaces, generics, impls and
// types that come first. See https://doc.rust-lang.org/rustc/symbol-mangling/v0.html.
var rustCratePattern = regexp.MustCompile(
	`^_R(?:N[A-Za-z]|[MX](?:s[0-9A-Za-z]*_)?|L[0-9A-Za-z]*_|[IYRQSAPOTa-z])*C(?:s[0-9A-Za-z]*_)?([0-9]+)_?(\w+)`)

// functionScope infers who owns a function, because OBI reports bare symbol names.
func functionScope(language, symbol string) string {
	switch language {
	case "go":
		return goScope(symbol)
	case "java":
		return prefixScope(symbol, javaRuntimePrefixes, javaDependencyPrefixes)
	case "dotnet":
		return prefixScope(symbol, dotnetRuntimePrefixes, dotnetDependencyPrefixes)
	case "nodejs":
		return nodeScope(symbol)
	case "cpp":
		return prefixScope(symbol, nativeRuntimePrefixes, nil)
	case "rust":
		return rustScope(symbol)
	default:
		return scopeApplication
	}
}

func goScope(symbol string) string {
	switch {
	case strings.HasPrefix(symbol, "main."):
		return scopeApplication
	case !strings.Contains(symbol, "."), hasAnyPrefix(symbol, goRuntimePrefixes):
		return scopeRuntime
	default:
		return scopeDependency
	}
}

func nodeScope(symbol string) string {
	switch {
	case strings.HasPrefix(symbol, "node:"):
		return scopeRuntime
	case strings.Contains(symbol, "/node_modules/"):
		return scopeDependency
	default:
		return scopeApplication
	}
}

func rustScope(symbol string) string {
	match := rustCratePattern.FindStringSubmatch(symbol)
	if match == nil {
		return prefixScope(symbol, nativeRuntimePrefixes, nil)
	}
	length, err := strconv.Atoi(match[1])
	if err == nil && length <= len(match[2]) && slices.Contains(rustRuntimeCrates, match[2][:length]) {
		return scopeRuntime
	}
	return scopeApplication
}

func prefixScope(symbol string, runtime, dependency []string) string {
	switch {
	case hasAnyPrefix(symbol, runtime):
		return scopeRuntime
	case hasAnyPrefix(symbol, dependency):
		return scopeDependency
	default:
		return scopeApplication
	}
}

func hasAnyPrefix(symbol string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(symbol, prefix) })
}

// inferLanguage covers the interval before OBI finishes attaching to a process,
// during which symbols are already available but the language is not.
func inferLanguage(process *processSymbols) string {
	if process.Language != "" {
		return process.Language
	}
	if _, found := slices.BinarySearch(process.Symbols, "runtime.main"); found {
		return "go"
	}
	return ""
}
