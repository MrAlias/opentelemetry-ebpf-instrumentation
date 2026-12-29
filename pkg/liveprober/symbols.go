// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/ianlancetaylor/demangle"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

type ProcessSymbols struct {
	PID              int    `json:"pid"`
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace"`
	Language         string `json:"language,omitempty"`
	// Module is the path of a Go executable's main module, which prefixes its own packages.
	Module  string   `json:"module,omitempty"`
	Symbols []string `json:"symbols"`
	// Names are readable forms of the mangled symbols of C++ and Rust.
	Names map[string]string `json:"names,omitempty"`
	// OwnSymbols are the ones that do not come from a library or the runtime. It is set only
	// for C, C++, and Rust.
	OwnSymbols []string `json:"own_symbols,omitzero"`
	// Stripped tells that the symbols are addresses, because the executable has no names.
	Stripped bool   `json:"stripped,omitempty"`
	Error    string `json:"error,omitempty"`
}

type ProcessInfo struct {
	PID              int    `json:"pid"`
	Executable       string `json:"executable,omitempty"`
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace"`
	Language         string `json:"language,omitempty"`
	// Metadata uses the names of the service selector fields as keys.
	Metadata map[string]string `json:"metadata,omitempty"`
	// Ready reports whether probes can attach now instead of staying pending.
	Ready bool `json:"ready"`
	// Excluded reports that the configuration keeps OBI from instrumenting the process.
	Excluded bool `json:"excluded,omitempty"`
}

type moduleResolver interface {
	LiveModule(app.PID) string
}

type symbolDescriber interface {
	DescribeLiveSymbols(app.PID, []string) config.DynamicSymbolDetails
}

type symbolQuery struct {
	result   ProcessSymbols
	resolver SymbolResolver
	identity processIdentity
}

func readableName(symbol string) string {
	name, err := demangle.ToString(symbol, demangle.NoParams, demangle.NoClones)
	if err != nil || name == symbol {
		return ""
	}
	return name
}

func (m *Manager) symbolQueries(criteria services.GlobDefinitionCriteria) []symbolQuery {
	m.mu.Lock()
	defer m.mu.Unlock()
	var queries []symbolQuery
	for _, pid := range m.matchingPIDsLocked(criteria) {
		service := m.serviceLocked(pid)
		query := symbolQuery{
			result: ProcessSymbols{
				PID: pid, ServiceName: service.uid.Name, ServiceNamespace: service.uid.Namespace,
				Language: service.language, Symbols: []string{},
			},
			resolver: m.symbols,
		}
		if bound, ok := m.targets[pid]; ok {
			query.identity = bound.identity
			if resolver, ok := bound.tracer.(SymbolResolver); ok {
				query.resolver = resolver
			}
		} else {
			var err error
			query.identity, err = m.identity(pid)
			if err != nil {
				query.result.Error = err.Error()
			}
		}
		queries = append(queries, query)
	}
	return queries
}

func (m *Manager) resolveSymbols(ctx context.Context, query symbolQuery) ProcessSymbols {
	result := query.result
	if result.Error != "" {
		return result
	}
	err := m.checkIdentity(ctx, &query)
	if err == nil {
		if query.resolver == nil {
			err = errors.New("target cannot resolve symbols")
		} else {
			result.Symbols, err = query.resolver.ResolveLiveSymbols(app.PID(result.PID), "*")
			if resolver, ok := query.resolver.(moduleResolver); ok {
				result.Module = resolver.LiveModule(app.PID(result.PID))
			}
			if describer, ok := query.resolver.(symbolDescriber); ok && err == nil {
				details := describer.DescribeLiveSymbols(app.PID(result.PID), result.Symbols)
				result.Names, result.OwnSymbols, result.Stripped = details.Names, details.Own, details.Stripped
			}
		}
	}
	if err == nil {
		err = m.checkIdentity(ctx, &query)
	}
	if err != nil {
		result.Symbols, result.Names, result.OwnSymbols, result.Stripped = []string{}, nil, nil, false
		result.Error = err.Error()
	}
	return result
}

// checkIdentity detects a process that was replaced since the query was created.
func (m *Manager) checkIdentity(ctx context.Context, query *symbolQuery) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	identity, err := m.identity(query.result.PID)
	if err != nil {
		return err
	}
	if identity != query.identity {
		return ErrTargetGone
	}
	return nil
}

func (m *Manager) ListSymbols(ctx context.Context, criteria services.GlobDefinitionCriteria) []ProcessSymbols {
	queries := m.symbolQueries(criteria)
	results := make([]ProcessSymbols, 0, len(queries))
	for _, query := range queries {
		results = append(results, m.resolveSymbols(ctx, query))
	}
	return results
}

// ListProcesses returns every discovered process when criteria is empty.
func (m *Manager) ListProcesses(criteria services.GlobDefinitionCriteria) []ProcessInfo {
	processes := m.processSnapshot(criteria)
	for i := range processes {
		processes[i].Executable, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", processes[i].PID))
	}
	return processes
}

func (m *Manager) processSnapshot(criteria services.GlobDefinitionCriteria) []ProcessInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	processes := make([]ProcessInfo, 0, len(m.matches))
	for pid, match := range m.matches {
		if len(criteria) != 0 && !match(criteria) {
			continue
		}
		service := m.serviceLocked(pid)
		_, ready := m.targets[pid]
		processes = append(processes, ProcessInfo{
			PID: pid, ServiceName: service.uid.Name, ServiceNamespace: service.uid.Namespace,
			Language: service.language, Metadata: maps.Clone(m.metadata[pid]), Ready: ready, Excluded: m.excluded[pid],
		})
	}
	slices.SortFunc(processes, func(a, b ProcessInfo) int { return a.PID - b.PID })
	return processes
}
