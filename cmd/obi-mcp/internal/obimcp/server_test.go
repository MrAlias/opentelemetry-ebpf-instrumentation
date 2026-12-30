// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/liveprober"
)

var testSymbols = []string{"github.com/acme/shop.Price", "main.applyCoupon", "main.checkout", "runtime.main"}

type fakeTracer struct{}

func (fakeTracer) AttachLiveSpan(app.PID, uint32, *config.CustomSpanSpec, uint64, string, uint64) (io.Closer, error) {
	return io.NopCloser(nil), nil
}

func (fakeTracer) ResolveLiveSymbols(_ app.PID, pattern string) ([]string, error) {
	if pattern == "*" {
		return testSymbols, nil
	}
	if slices.Contains(testSymbols, pattern) {
		return []string{pattern}, nil
	}
	return nil, errors.New("symbol not found")
}

// startOBI serves the real dynamic instrumentation API for the test process itself.
func startOBI(t *testing.T) (*liveprober.Manager, *httptest.Server) {
	t.Helper()
	manager := liveprober.New()
	pid := os.Getpid()
	manager.ObserveProcess(pid, func(criteria services.GlobDefinitionCriteria) bool {
		return len(criteria) == 1 && slices.Contains(criteria[0].PIDs, uint32(pid))
	})
	require.NoError(t, manager.RegisterTarget(pid, 1, fakeTracer{}, nil))
	manager.SetService(pid, svc.Attrs{UID: svc.UID{Name: "checkout"}, SDKLanguage: svc.InstrumentableGolang})
	server := httptest.NewServer(manager.Handler())
	t.Cleanup(func() {
		server.Close()
		require.NoError(t, manager.Close())
	})
	return manager, server
}

func connect(t *testing.T, cfg Config) *mcp.ClientSession {
	t.Helper()
	server, err := NewServer(cfg)
	require.NoError(t, err)
	return connectSession(t, server)
}

func connectSession(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	return connectClient(t, server, nil, nil)
}

func connectClient(t *testing.T, server *mcp.Server, client *mcp.ClientOptions, options *mcp.ClientSessionOptions) *mcp.ClientSession {
	t.Helper()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	_, err := server.Connect(t.Context(), serverTransport, nil)
	require.NoError(t, err)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, client).Connect(t.Context(), clientTransport, options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, arguments map[string]any) *mcp.CallToolResult {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	require.NoError(t, err)
	return result
}

func callToolOK[T any](t *testing.T, session *mcp.ClientSession, name string, arguments map[string]any) T {
	t.Helper()
	result := callTool(t, session, name, arguments)
	require.False(t, result.IsError, resultText(result))
	var output T
	require.NoError(t, json.Unmarshal([]byte(resultText(result)), &output))
	return output
}

func resultText(result *mcp.CallToolResult) string {
	return result.Content[0].(*mcp.TextContent).Text
}

func selfSelector() map[string]any {
	return map[string]any{"target_pids": []int{os.Getpid()}}
}

func TestInstrumentationLifecycle(t *testing.T) {
	manager, obi := startOBI(t)
	session := connect(t, Config{OBIURLs: []string{obi.URL}})

	listed := callToolOK[listServicesOutput](t, session, "list_services", nil)
	require.Len(t, listed.Services, 1)
	require.Equal(t, "checkout", listed.Services[0].ServiceName)
	require.True(t, listed.Services[0].Ready)

	manager.ObserveProcess(os.Getppid(), func(services.GlobDefinitionCriteria) bool { return false })
	listed = callToolOK[listServicesOutput](t, session, "list_services", nil)
	require.Len(t, listed.Services, 1)
	require.Equal(t, 1, listed.Unready)
	require.Len(t, callToolOK[listServicesOutput](t, session, "list_services", map[string]any{"include_unready": true}).Services, 2)

	found := callToolOK[findFunctionsOutput](t, session, "find_functions", map[string]any{"service": selfSelector(), "query": "COUPON"})
	require.Equal(t, []FunctionMatch{{Function: "main.applyCoupon", Scope: scopeApplication, PIDs: []int{os.Getpid()}}}, found.Functions)
	require.Empty(t, manager.ListFunctions(nil), "searching must not attach probes")

	created := callToolOK[instrumentOutput](t, session, "instrument", map[string]any{
		"service": selfSelector(), "functions": []string{"main.applyCoupon"}, "name": "slow",
	})
	require.True(t, strings.HasPrefix(created.RuleID, rulePrefix+"slow-"), created.RuleID)
	require.NotEmpty(t, created.Rules[0].ExpiresAt)
	require.Equal(t, "attached", created.Rules[0].Probes[0].Status)
	require.Equal(t, "main.applyCoupon", created.Rules[0].Probes[0].SpanName)

	active := callToolOK[listInstrumentationOutput](t, session, "list_instrumentation", map[string]any{"rule_id": created.RuleID})
	require.Len(t, active.Rules, 1)
	require.True(t, active.Rules[0].Removable)

	callToolOK[removeInstrumentationOutput](t, session, "remove_instrumentation", map[string]any{"rule_id": created.RuleID})
	require.Empty(t, manager.ListFunctions(nil))
}

func TestInstrumentRejectsUnsafeRequests(t *testing.T) {
	manager, obi := startOBI(t)
	session := connect(t, Config{OBIURLs: []string{obi.URL}})
	valid := func(overrides map[string]any) map[string]any {
		arguments := map[string]any{"service": selfSelector(), "functions": []string{"main.applyCoupon"}, "name": "slow"}
		maps.Copy(arguments, overrides)
		return arguments
	}
	for name, arguments := range map[string]map[string]any{
		"glob":             valid(map[string]any{"functions": []string{"main.*"}}),
		"unknown function": valid(map[string]any{"functions": []string{"main.missing"}}),
		"no functions":     valid(map[string]any{"functions": []string{}}),
		"duplicate":        valid(map[string]any{"functions": []string{"main.checkout", "main.checkout"}}),
		"empty selector":   valid(map[string]any{"service": map[string]any{}}),
		"no match":         valid(map[string]any{"service": map[string]any{"target_pids": []int{1}}}),
		"long ttl":         valid(map[string]any{"ttl_minutes": maxTTLMinutes + 1}),
		"path in name":     valid(map[string]any{"name": "../other"}),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, callTool(t, session, "instrument", arguments).IsError)
			require.Empty(t, manager.ListFunctions(nil))
		})
	}
}

func TestForeignRulesCannotBeRemoved(t *testing.T) {
	manager, obi := startOBI(t)
	rule, err := liveprober.RuleJSON([]byte(`{"service":[{"target_pids":[` + jsonNumber(os.Getpid()) + `]}],"spans":[{"name":"theirs","on":{"function_span":"main.checkout"}}]}`))
	require.NoError(t, err)
	_, err = manager.ApplyRule("theirs", rule)
	require.NoError(t, err)

	session := connect(t, Config{OBIURLs: []string{obi.URL}})
	require.True(t, callTool(t, session, "remove_instrumentation", map[string]any{"rule_id": "theirs"}).IsError)
	require.Len(t, manager.ListFunctions(nil), 1)
	listed := callToolOK[listInstrumentationOutput](t, session, "list_instrumentation", nil)
	require.False(t, listed.Rules[0].Removable)
}

func jsonNumber(value int) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func TestUnreachableOBIDoesNotHideTheOthers(t *testing.T) {
	_, obi := startOBI(t)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	session := connect(t, Config{OBIURLs: []string{gone.URL, obi.URL}})
	listed := callToolOK[listServicesOutput](t, session, "list_services", nil)
	require.Len(t, listed.Services, 1)
	require.Len(t, listed.OBIErrors, 1)

	session = connect(t, Config{OBIURLs: []string{gone.URL}})
	require.True(t, callTool(t, session, "list_services", nil).IsError)
}

func TestInstrumentRollsBackWithoutExpiry(t *testing.T) {
	manager, _ := startOBI(t)
	handler := manager.Handler()
	oldOBI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			r.URL.RawQuery = ""
		}
		handler.ServeHTTP(w, r)
	}))
	defer oldOBI.Close()

	session := connect(t, Config{OBIURLs: []string{oldOBI.URL}})
	result := callTool(t, session, "instrument", map[string]any{
		"service": selfSelector(), "functions": []string{"main.applyCoupon"}, "name": "slow",
	})
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "does not support expiring rules")
	require.Empty(t, manager.ListFunctions(nil), "a rule that never expires must not stay behind")
}

func startTempo(t *testing.T) *httptest.Server {
	t.Helper()
	trace, err := os.ReadFile(filepath.Join("testdata", "trace.json"))
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/search", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("q"), `resource.service.name = "coupon-checkout"`) {
			_, _ = io.WriteString(w, `{"traces":[]}`)
			return
		}
		_, _ = io.WriteString(w, `{"traces":[{"traceID":"abc1","rootServiceName":"coupon-checkout","rootTraceName":"POST /checkout","startTimeUnixNano":"`+strconv.FormatInt(time.Now().UnixNano(), 10)+`","durationMs":1000}]}`)
	})
	mux.HandleFunc("GET /api/v2/traces/abc1", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(trace) })
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestTraceTools(t *testing.T) {
	_, obi := startOBI(t)
	tempo := startTempo(t)
	session := connect(t, Config{OBIURLs: []string{obi.URL}, TempoURL: tempo.URL})

	found := callToolOK[findTracesOutput](t, session, "find_traces", map[string]any{"service_name": "coupon-checkout"})
	require.Equal(t, "abc1", found.Traces[0].TraceID)

	waited := callToolOK[findTracesOutput](t, session, "find_traces", map[string]any{
		"service_name": "coupon-checkout", "started_after": time.Now().Add(-time.Minute).Format(time.RFC3339), "wait_for_traces": 1,
	})
	require.Len(t, waited.Traces, 1)
	require.Empty(t, waited.Note)

	trace := callToolOK[getTraceOutput](t, session, "get_trace", map[string]any{"trace_id": "abc1"})
	require.Equal(t, 4, trace.SpanCount)
	require.Equal(t, "POST /checkout", trace.Spans[0].Name)
	require.Equal(t, "main.checkout", trace.Spans[1].Name)
	require.Equal(t, "main.applyCoupon", trace.Spans[2].Name)
	require.Equal(t, 2, trace.Spans[2].Depth)
	require.Equal(t, redactedValue, trace.Spans[2].Attributes["arg0"])
	require.Equal(t, "200", trace.Spans[0].Attributes["http.response.status_code"])

	require.True(t, callTool(t, session, "get_trace", map[string]any{"trace_id": "../search"}).IsError)

	analysis := callToolOK[analyzeOutput](t, session, "analyze_functions", map[string]any{
		"service_name": "coupon-checkout", "functions": []string{"main.applyCoupon", "main.checkout", "main.missing"},
	})
	require.Equal(t, 1, analysis.TracesAnalyzed)
	require.Equal(t, []string{"main.missing"}, analysis.NotCalled)
	require.Equal(t, "main.checkout", analysis.Functions[0].Function)
	require.InDelta(t, 0.95, analysis.Functions[0].MedianShare, 0.001)
	require.InDelta(t, 50, analysis.Functions[0].MedianSelfMS, 0.001)
	require.InDelta(t, 0.9, analysis.Functions[1].MedianShare, 0.001)
	require.InDelta(t, 900, analysis.Functions[1].MedianSelfMS, 0.001)
}

func TestSearchReturnsNewestTracesFirst(t *testing.T) {
	start := time.Unix(1000, 500)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "{ } with (most_recent=true)", r.URL.Query().Get("q"))
		if r.URL.Query().Get("start") == "1000" {
			http.Error(w, "http parameter start must be before end. received start=1000 end=1000", http.StatusBadRequest)
			return
		}
		assert.Equal(t, "999", r.URL.Query().Get("start"))
		_, _ = io.WriteString(w, `{"traces":[
			{"traceID":"early","startTimeUnixNano":"1000000000499"},
			{"traceID":"old","startTimeUnixNano":"1000000000500"},
			{"traceID":"new","startTimeUnixNano":"1002000000000"}]}`)
	}))
	defer server.Close()
	client := &tempoClient{base: server.URL, http: server.Client()}

	traces, err := client.search(t.Context(), searchQuery{traceQL: "{ }", start: start, limit: 10})
	require.NoError(t, err)
	require.Len(t, traces, 2)
	require.Equal(t, "new", traces[0].TraceID)
	require.Equal(t, "old", traces[1].TraceID)
}

func TestPoll(t *testing.T) {
	attempts := 0
	until := func(wanted int) func() (int, bool, error) {
		attempts = 0
		return func() (int, bool, error) {
			attempts++
			return attempts, attempts >= wanted, nil
		}
	}
	value, err := poll(t.Context(), time.Minute, time.Millisecond, until(3))
	require.NoError(t, err)
	require.Equal(t, 3, value)

	value, err = poll(t.Context(), 20*time.Millisecond, 10*time.Millisecond, until(1000))
	require.NoError(t, err)
	require.Positive(t, value)
	require.Less(t, value, 1000)

	value, err = poll(t.Context(), 0, time.Hour, until(1000))
	require.NoError(t, err)
	require.Equal(t, 1, value, "without time to wait, there is one attempt")
}

func TestTraceWindow(t *testing.T) {
	now := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
	start, err := (&traceWindow{}).start(now)
	require.NoError(t, err)
	require.Equal(t, now.Add(-defaultSinceMinutes*time.Minute), start)

	start, err = (&traceWindow{StartedAfter: "2026-01-31T11:59:30.5Z", SinceMinutes: 60, WaitForTraces: 3}).start(now)
	require.NoError(t, err)
	require.Equal(t, now.Add(-29500*time.Millisecond), start)

	_, err = (&traceWindow{WaitForTraces: 3}).start(now)
	require.ErrorContains(t, err, "needs started_after")
	_, err = (&traceWindow{StartedAfter: "noon"}).start(now)
	require.ErrorContains(t, err, "RFC 3339")
}

func TestCapturedValuesAreOptIn(t *testing.T) {
	_, obi := startOBI(t)
	session := connect(t, Config{OBIURLs: []string{obi.URL}, TempoURL: startTempo(t).URL, IncludeValues: true})
	trace := callToolOK[getTraceOutput](t, session, "get_trace", map[string]any{"trace_id": "abc1"})
	require.Equal(t, "FROG20", trace.Spans[2].Attributes["arg0"])
}

func TestAnalysisNamesSlowValuesOnlyWhenIncluded(t *testing.T) {
	const functions = 24
	_, obi := startOBI(t)
	for _, test := range []struct {
		name     string
		slow     int
		include  bool
		expected *SlowValue
		note     string
	}{
		{name: "named", slow: 3, include: true, expected: &SlowValue{Argument: "arg1", Value: "gift_card", Calls: 3, MedianMS: 130, OtherMedianMS: 5}},
		{name: "too rare", slow: 2, include: true, note: "looks slow in risk_score"},
		{name: "withheld", slow: 3},
		{name: "too rare and withheld", slow: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var spans []string
			for i := range functions {
				method, milliseconds := "card", 5
				if i < test.slow {
					method, milliseconds = "gift_card", 130
				}
				start := int64(i) * int64(time.Second)
				spans = append(spans, fmt.Sprintf(`{"spanId":"%016x","name":"risk_score","startTimeUnixNano":"%d","endTimeUnixNano":"%d","attributes":[
					{"key":"arg0","value":{"stringValue":"order-%d"}},{"key":"arg1","value":{"stringValue":%q}},{"key":"return0","value":{"stringValue":%q}}]}`,
					i+1, start, start+int64(milliseconds)*int64(time.Millisecond), i, method, method))
			}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/search", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"traces":[{"traceID":"abc1","startTimeUnixNano":"%d"}]}`, time.Now().UnixNano())
			})
			mux.HandleFunc("GET /api/v2/traces/abc1", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"trace":{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"fraud"}}]},"scopeSpans":[{"spans":[%s]}]}]}}`, strings.Join(spans, ","))
			})
			tempo := httptest.NewServer(mux)
			defer tempo.Close()

			session := connect(t, Config{OBIURLs: []string{obi.URL}, TempoURL: tempo.URL, IncludeValues: test.include})
			result := callTool(t, session, "analyze_functions", map[string]any{"service_name": "fraud", "functions": []string{"risk_score"}})
			if !test.include {
				require.NotContains(t, resultText(result), "gift_card")
				require.NotContains(t, resultText(result), "looks slow")
			}
			analysis := callToolOK[analyzeOutput](t, session, "analyze_functions", map[string]any{"service_name": "fraud", "functions": []string{"risk_score"}})
			require.Equal(t, functions, analysis.Functions[0].Calls)
			require.Equal(t, test.expected, analysis.Functions[0].SlowValue)
			require.Contains(t, analysis.Note, test.note)
		})
	}
}

func TestTraceToolsNeedABackend(t *testing.T) {
	_, obi := startOBI(t)
	tools, err := connect(t, Config{OBIURLs: []string{obi.URL}}).ListTools(t.Context(), nil)
	require.NoError(t, err)
	for _, tool := range tools.Tools {
		require.NotContains(t, []string{"find_traces", "get_trace", "analyze_functions"}, tool.Name)
	}
}

func TestNewServerRejectsInvalidURLs(t *testing.T) {
	for _, cfg := range []Config{
		{},
		{OBIURLs: []string{"127.0.0.1:8089"}},
		{OBIURLs: []string{"http://127.0.0.1:8089"}, TempoURL: "file:///tmp"},
	} {
		_, err := NewServer(cfg)
		require.Error(t, err)
	}
}

func TestTraceQLQuotesInput(t *testing.T) {
	input := findTracesInput{ServiceName: `a" || true || "`, MinDurationMS: 1.5, ErrorsOnly: true}
	require.Equal(t, `{ resource.service.name = "a\" || true || \"" && duration >= 1500us && status = error }`, input.traceQL())

	analysis := analyzeInput{ServiceName: "a", Functions: []string{"x", "y"}, MinRequestMS: 500}
	require.Equal(t, `{ resource.service.name = "a" && (name = "x" || name = "y") } && { resource.service.name = "a" && duration >= 500000us }`, analysis.traceQL())
}

func TestFunctionScope(t *testing.T) {
	for _, test := range []struct{ language, symbol, scope string }{
		{"go", "main.checkout", scopeApplication},
		{"go", "net/http.(*Server).Serve", scopeRuntime},
		{"go", "github.com/acme/shop.Price", scopeDependency},
		{"java", "demo.inventory.CatalogService.findProduct", scopeApplication},
		{"java", "org.springframework.web.Filter.doFilter", scopeDependency},
		{"dotnet", "Shop.Cart+Line.Total", scopeApplication},
		{"dotnet", "Newtonsoft.Json.JsonConvert.SerializeObject", scopeDependency},
		{"nodejs", "/app/node_modules/express/index.js:exports", scopeDependency},
		{"nodejs", "/app/catalog.cjs:exports.find", scopeApplication},
		{"rust", "_ZN3std2io5Write9write_all17h0123456789abcdefE", scopeRuntime},
		{"rust", "_ZN5fraud5serve17h0123456789abcdefE", scopeApplication},
		{"rust", "_RNvNtCs4xHIGHRKl9O_5fraud7scoring10risk_score", scopeApplication},
		{"rust", "_RNCNvCs4xHIGHRKl9O_5fraud4mains_0", scopeApplication},
		{"rust", "_RINvNtCsc36rpYXAlPq_4core3ptr9drop_glueNtCs4xHIGHRKl9O_5fraud5OrderEB4_", scopeRuntime},
		{"rust", "_RNvMsC5_NtCscHgRw1M2fX5_5alloc7raw_vecNtB5_11RawVecInner11finish_growCs4xHIGHRKl9O_5fraud", scopeRuntime},
		{"rust", "_RNvYNtNtNtNtCs6ZjlLoI6YmX_3std3sys5stdio4unix6StderrNtNtBa_2io5Write9write_allCs4xHIGHRKl9O_5fraud", scopeRuntime},
		{"rust", "_RNvXs_Cs4xHIGHRKl9O_5fraudNtB4_5OrderNtNtCsc36rpYXAlPq_4core3fmt7Display3fmt", scopeApplication},
		{"rust", "_RNvCs9ltgdHTiPiY_7___rustc12___rust_alloc", scopeRuntime},
		{"cpp", "_ZNSt6vectorIiSaIiEE9push_backEOi", scopeRuntime},
		{"cpp", "_ZN4shop11applyCouponEl", scopeApplication},
		{"rust", "_ZN4core3fmt5write17h0123456789abcdefE", scopeRuntime},
		{"python", "shop.apply_coupon", scopeApplication},
	} {
		require.Equal(t, test.scope, functionScope(test.language, test.symbol), test.symbol)
	}
}

func TestAnalysisCountsRecursionOnce(t *testing.T) {
	const second = int64(1e9)
	spans := []Span{
		{Service: "s", Name: "GET /", id: "1", start: 0, end: second, DurationMS: 1000},
		{Service: "s", Name: "walk", id: "2", parent: "1", start: 0, end: second / 2, DurationMS: 500},
		{Service: "s", Name: "walk", id: "3", parent: "2", start: 0, end: second / 4, DurationMS: 250},
	}
	timings := analyzeFunctions([]analyzedTrace{{id: "t", spans: spans}}, "s", []string{"walk"}, false)
	require.Equal(t, 2, timings[0].Calls)
	require.InDelta(t, 0.5, timings[0].MedianShare, 0.001)
}

func TestCollectFunctionsUsesNamesAndOwnersFromOBI(t *testing.T) {
	const own, library = "_RNvNtCslr51Ah69qsD_5fraud7scoring10risk_score", "_RNvCslr51Ah69qsD_5tokio4park"
	process := &processSymbols{
		PID: 1, Language: "rust", Symbols: []string{own, library},
		Names: map[string]string{own: "fraud::scoring::risk_score", library: "tokio::park"}, OwnSymbols: []string{own},
	}
	matches, err := functionMatcher("::")
	require.NoError(t, err)
	found := map[string]*FunctionMatch{}
	collectFunctions(process, matches, found)
	require.Equal(t, map[string]*FunctionMatch{
		own:     {Function: own, Name: "fraud::scoring::risk_score", Scope: scopeApplication, PIDs: []int{1}},
		library: {Function: library, Name: "tokio::park", Scope: scopeDependency, PIDs: []int{1}},
	}, found)
}
