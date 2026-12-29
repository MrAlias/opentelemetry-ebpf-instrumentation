// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

type symbolResolverFunc func(app.PID, string) ([]string, error)

func (f symbolResolverFunc) ResolveLiveSymbols(pid app.PID, pattern string) ([]string, error) {
	return f(pid, pattern)
}

func TestSymbolsHTTPBeforeAttachingProbes(t *testing.T) {
	m := New()
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	m.identity = func(int) (processIdentity, error) { return processIdentity{startTime: 42}, nil }
	var resolved []app.PID
	m.Configure(config.DefaultDynamicInstrumentationConfig(), symbolResolverFunc(func(pid app.PID, pattern string) ([]string, error) {
		require.Equal(t, "*", pattern)
		resolved = append(resolved, pid)
		// A listing must release the manager lock before reading binary symbols.
		require.Empty(t, m.ListFunctions(nil))
		return []string{"main.(*Handler).ServeHTTP", "main.echo"}, nil
	}), nil)
	for _, pid := range []int{456, 123} {
		m.ObserveProcess(pid, func(criteria services.GlobDefinitionCriteria) bool {
			for _, selector := range criteria {
				for _, selected := range selector.PIDs {
					if int(selected) == pid {
						return true
					}
				}
			}
			return false
		})
	}
	m.SetService(123, svc.Attrs{UID: svc.UID{Name: "testserver", Namespace: "demo"}, SDKLanguage: svc.InstrumentableGolang})
	handler := m.Handler()
	for _, test := range []struct {
		service string
		pids    []int
	}{
		{service: `[{"target_pids":[123]}]`, pids: []int{123}},
		{service: `[{"target_pids":[456]},{"target_pids":[123]}]`, pids: []int{123, 456}},
		{service: `[{"target_pids":[789]}]`, pids: []int{}},
	} {
		t.Run(test.service, func(t *testing.T) {
			resolved = nil
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/symbols?service="+url.QueryEscape(test.service), nil))
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			var result struct {
				Processes []ProcessSymbols `json:"processes"`
			}
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
			require.NotNil(t, result.Processes)
			require.Len(t, result.Processes, len(test.pids))
			require.Len(t, resolved, len(test.pids))
			for i, process := range result.Processes {
				require.Equal(t, test.pids[i], process.PID)
				require.Equal(t, app.PID(process.PID), resolved[i])
				require.Equal(t, []string{"main.(*Handler).ServeHTTP", "main.echo"}, process.Symbols)
				require.Empty(t, process.Error)
				if process.PID == 123 {
					require.Equal(t, "testserver", process.ServiceName)
					require.Equal(t, "demo", process.ServiceNamespace)
					require.Equal(t, "go", process.Language)
				}
			}
			require.Empty(t, m.rules)
			require.Empty(t, m.targets)
			require.Empty(t, m.ListFunctions(nil))
		})
	}
}

func TestSymbolsHTTPRejectsInvalidCriteria(t *testing.T) {
	m := New()
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	for _, service := range []string{"", "[]", "null", "[{}]", "{", `[{"target_pid":[123]}]`, `[{"exe_path":"["}]`} {
		t.Run(service, func(t *testing.T) {
			response := httptest.NewRecorder()
			m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/symbols?service="+url.QueryEscape(service), nil))
			require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
		})
	}
}

func TestSymbolsHTTPKeepsSuccessfulProcessesOnFailure(t *testing.T) {
	m, tracer := dynamicManager(t)
	m.ObserveProcess(456, func(services.GlobDefinitionCriteria) bool { return true })
	m.Configure(config.DefaultDynamicInstrumentationConfig(), symbolResolverFunc(func(pid app.PID, _ string) ([]string, error) {
		require.Equal(t, app.PID(456), pid, "registered targets must reuse their tracer's resolver")
		return nil, errors.New("executable has no resolvable function symbols")
	}), nil)
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/symbols?service="+url.QueryEscape(`[{"target_pids":[123,456]}]`), nil))
	require.Equal(t, http.StatusMultiStatus, response.Code, response.Body.String())
	var result struct {
		Processes []ProcessSymbols `json:"processes"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	require.Len(t, result.Processes, 2)
	require.Equal(t, []string{"main.one", "main.two"}, result.Processes[0].Symbols)
	require.Empty(t, result.Processes[0].Error)
	require.Empty(t, result.Processes[1].Symbols)
	require.Contains(t, result.Processes[1].Error, "no resolvable function symbols")
	require.Empty(t, tracer.links)
}

func TestSymbolsRejectsChangedProcess(t *testing.T) {
	for _, duringRead := range []bool{false, true} {
		t.Run(strconv.FormatBool(duringRead), func(t *testing.T) {
			m, tracer := dynamicManager(t)
			identity := processIdentity{startTime: 99}
			m.identity = func(int) (processIdentity, error) { return identity, nil }
			if duringRead {
				identity.startTime = 42
				delete(m.targets, 123)
				m.symbols = symbolResolverFunc(func(app.PID, string) ([]string, error) {
					identity.startTime++
					return []string{"wrong.process"}, nil
				})
			}
			results := m.ListSymbols(t.Context(), ruleFor(t, "main.one").Service)
			require.Len(t, results, 1)
			require.Empty(t, results[0].Symbols)
			require.Equal(t, ErrTargetGone.Error(), results[0].Error)
			require.Empty(t, tracer.links)
		})
	}
}

func TestSymbolsCanceledRequestSkipsResolution(t *testing.T) {
	m, _ := dynamicManager(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	results := m.ListSymbols(ctx, ruleFor(t, "main.one").Service)
	require.Len(t, results, 1)
	require.Empty(t, results[0].Symbols)
	require.Equal(t, context.Canceled.Error(), results[0].Error)
}

func TestListProcessesOverHTTP(t *testing.T) {
	m, _ := dynamicManager(t)
	m.SetService(123, svc.Attrs{UID: svc.UID{Name: "checkout", Namespace: "demo"}, SDKLanguage: svc.InstrumentableGolang})
	m.SetProcessMetadata(123, map[string]string{"k8s_namespace": "shop"})
	m.ObserveProcess(124, func(services.GlobDefinitionCriteria) bool { return false })
	list := func(query string) []ProcessInfo {
		request := httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/processes"+query, nil)
		response := httptest.NewRecorder()
		m.Handler().ServeHTTP(response, request)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body struct {
			Processes []ProcessInfo `json:"processes"`
		}
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
		return body.Processes
	}
	processes := list("")
	require.Len(t, processes, 2)
	require.Equal(t, "checkout", processes[0].ServiceName)
	require.Equal(t, "go", processes[0].Language)
	require.Equal(t, map[string]string{"k8s_namespace": "shop"}, processes[0].Metadata)
	require.True(t, processes[0].Ready)
	require.False(t, processes[1].Ready)
	require.Len(t, list("?service="+url.QueryEscape(`[{"target_pids":[123]}]`)), 1)
}

func TestServiceNameFollowsLateMetadata(t *testing.T) {
	m, tracer := dynamicManager(t)
	service := svc.Attrs{UID: svc.UID{Name: "node"}}
	require.NoError(t, m.RegisterTarget(123, 1, tracer, func() svc.Attrs { return service }))
	m.SetService(123, service)
	require.Equal(t, "node", m.ListProcesses(nil)[0].ServiceName)

	service.UID.Name = "inventory"
	require.Equal(t, "inventory", m.ListProcesses(nil)[0].ServiceName)
}

type describingResolver struct{ symbolResolverFunc }

func (describingResolver) DescribeLiveSymbols(app.PID, []string) config.DynamicSymbolDetails {
	return config.DynamicSymbolDetails{Names: map[string]string{"_ZN4shop3taxEl": "shop::tax"}, Own: []string{}}
}

func TestSymbolsIncludeNamesAndOwners(t *testing.T) {
	m := New()
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	m.identity = func(int) (processIdentity, error) { return processIdentity{startTime: 42}, nil }
	m.Configure(config.DefaultDynamicInstrumentationConfig(), describingResolver{func(app.PID, string) ([]string, error) {
		return []string{"_ZN4shop3taxEl"}, nil
	}}, nil)
	m.ObserveProcess(1, func(services.GlobDefinitionCriteria) bool { return true })
	symbols := m.ListSymbols(t.Context(), services.GlobDefinitionCriteria{{}})
	require.Len(t, symbols, 1)
	require.Equal(t, "shop::tax", symbols[0].Names["_ZN4shop3taxEl"])
	encoded, err := json.Marshal(symbols[0])
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"own_symbols":[]`)
	require.Equal(t, "shop::tax", readableName("_ZN4shop3taxEl"))
	require.Empty(t, readableName("main.applyCoupon"))
}
