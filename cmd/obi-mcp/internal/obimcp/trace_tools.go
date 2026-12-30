// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultTraceLimit   = 10
	maxTraceLimit       = 50
	defaultSinceMinutes = 15
	maxSinceMinutes     = 24 * 60
	defaultSpanLimit    = 100
	maxSpanLimit        = 500

	// Many MCP clients give up on a tool call after 60 seconds.
	maxTraceWait      = 50 * time.Second
	traceWaitInterval = 3 * time.Second

	rareValueNote = " An argument value looks slow in %s, but too few calls had it to be sure. After more traffic, call again with a higher max_traces, at most 50, and without min_request_ms."
)

func (s *service) addTraceTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "find_traces",
		Description: "Search recent traces of a service, newest first, for a baseline or for evidence. New traces can take about a minute to become searchable: to see the effect of a change, set started_after and wait_for_traces instead of searching repeatedly.",
		Annotations: readOnly("Find traces"),
	}, s.findTraces)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_trace",
		Description: "Read one trace as a depth-first list of spans.",
		Annotations: readOnly("Get trace"),
	}, s.getTrace)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "analyze_functions",
		Description: "Measure instrumented functions across recent traces: duration, self time, errors and share of the enclosing request, largest share first. When captured values can be shown, it also names an argument value whose calls are clearly slower. New traces can take about a minute to become searchable: after instrument, set started_after and wait_for_traces instead of calling this repeatedly.",
		Annotations: readOnly("Analyze functions"),
	}, s.analyze)
}

// traceWindow selects traces by age. It is part of the input of every tool that searches traces.
type traceWindow struct {
	SinceMinutes  int    `json:"since_minutes,omitempty" jsonschema:"how far back to search; 15 by default; ignored with started_after"`
	StartedAfter  string `json:"started_after,omitempty" jsonschema:"only traces that started after this RFC 3339 time, such as active_since from instrument or apply_action"`
	WaitForTraces int    `json:"wait_for_traces,omitempty" jsonschema:"wait up to 50 seconds until this many traces match; needs started_after"`
}

func (w *traceWindow) start(now time.Time) (time.Time, error) {
	if w.StartedAfter == "" {
		if w.WaitForTraces != 0 {
			return time.Time{}, errors.New("wait_for_traces needs started_after, because older traces would end the wait")
		}
		since := boundedDefault(w.SinceMinutes, defaultSinceMinutes, maxSinceMinutes)
		return now.Add(-time.Duration(since) * time.Minute), nil
	}
	start, err := time.Parse(time.RFC3339, w.StartedAfter)
	if err != nil {
		return time.Time{}, errors.New("started_after must be an RFC 3339 time, such as 2026-01-31T12:00:00Z")
	}
	return start, nil
}

type findTracesInput struct {
	traceWindow

	ServiceName   string  `json:"service_name" jsonschema:"OpenTelemetry service name from list_services"`
	SpanName      string  `json:"span_name,omitempty" jsonschema:"exact span name; for an instrumented function this is its full name"`
	MinDurationMS float64 `json:"min_duration_ms,omitempty" jsonschema:"only spans at least this long"`
	ErrorsOnly    bool    `json:"errors_only,omitempty"`
	Limit         int     `json:"limit,omitempty" jsonschema:"10 by default and at most 50"`
}

type findTracesOutput struct {
	Traces []TraceSummary `json:"traces"`
	Note   string         `json:"note,omitempty"`
}

func (i *findTracesInput) traceQL() string {
	conditions := []string{"resource.service.name = " + strconv.Quote(i.ServiceName)}
	if i.SpanName != "" {
		conditions = append(conditions, "name = "+strconv.Quote(i.SpanName))
	}
	if i.MinDurationMS > 0 {
		conditions = append(conditions, "duration >= "+traceQLDuration(i.MinDurationMS))
	}
	if i.ErrorsOnly {
		conditions = append(conditions, "status = error")
	}
	return "{ " + strings.Join(conditions, " && ") + " }"
}

// searchTraces also returns a note when it stopped waiting before it found enough traces.
func (s *service) searchTraces(ctx context.Context, traceQL string, window *traceWindow, limit int) ([]TraceSummary, string, error) {
	start, err := window.start(time.Now())
	if err != nil {
		return nil, "", err
	}
	query := searchQuery{traceQL: traceQL, start: start, limit: boundedDefault(limit, defaultTraceLimit, maxTraceLimit)}
	wanted := min(window.WaitForTraces, query.limit)
	traces, err := waitForTraces(ctx, wanted, maxTraceWait, traceWaitInterval, func() ([]TraceSummary, error) {
		return s.tempo.search(ctx, query)
	})
	if err != nil || len(traces) >= wanted {
		return traces, "", err
	}
	note := fmt.Sprintf("Only %d of %d traces were searchable after waiting %s. Call again with the same arguments, unless the service had no matching traffic.", len(traces), wanted, maxTraceWait)
	return traces, note, nil
}

// waitForTraces repeats the search until it finds enough traces or the time is up.
func waitForTraces(ctx context.Context, wanted int, limit, interval time.Duration, search func() ([]TraceSummary, error)) ([]TraceSummary, error) {
	deadline := time.Now().Add(limit)
	for {
		traces, err := search()
		if err != nil || len(traces) >= wanted || time.Now().Add(interval).After(deadline) {
			return traces, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (s *service) findTraces(ctx context.Context, _ *mcp.CallToolRequest, input findTracesInput) (*mcp.CallToolResult, findTracesOutput, error) {
	if input.ServiceName == "" {
		return nil, findTracesOutput{}, errors.New("service_name is required")
	}
	traces, note, err := s.searchTraces(ctx, input.traceQL(), &input.traceWindow, input.Limit)
	return nil, findTracesOutput{Traces: traces, Note: note}, err
}

type getTraceInput struct {
	TraceID string `json:"trace_id"`
	Limit   int    `json:"limit,omitempty" jsonschema:"most spans to return; 100 by default and at most 500"`
}

type getTraceOutput struct {
	TraceID   string `json:"trace_id"`
	SpanCount int    `json:"span_count"`
	Truncated bool   `json:"truncated,omitempty"`
	Spans     []Span `json:"spans"`
}

func (s *service) getTrace(ctx context.Context, _ *mcp.CallToolRequest, input getTraceInput) (*mcp.CallToolResult, getTraceOutput, error) {
	spans, err := s.tempo.trace(ctx, input.TraceID)
	if err != nil {
		return nil, getTraceOutput{}, err
	}
	limit := boundedDefault(input.Limit, defaultSpanLimit, maxSpanLimit)
	shown := spans[:min(limit, len(spans))]
	return nil, getTraceOutput{TraceID: input.TraceID, SpanCount: len(spans), Truncated: len(shown) < len(spans), Spans: shown}, nil
}

type analyzeInput struct {
	traceWindow

	ServiceName  string   `json:"service_name" jsonschema:"OpenTelemetry service name from list_services"`
	Functions    []string `json:"functions" jsonschema:"instrumented functions; 1 to 10"`
	MinRequestMS float64  `json:"min_request_ms,omitempty" jsonschema:"only traces where a span of the service took at least this long; use it to separate slow requests from normal ones"`
	MaxTraces    int      `json:"max_traces,omitempty" jsonschema:"10 by default and at most 50"`
}

type analyzeOutput struct {
	TracesAnalyzed int              `json:"traces_analyzed"`
	Functions      []FunctionTiming `json:"functions"`
	NotCalled      []string         `json:"functions_without_spans,omitempty" jsonschema:"not called in the analyzed traces, or not attached"`
	TraceErrors    []string         `json:"trace_errors,omitempty"`
	Note           string           `json:"note,omitempty"`
}

func (i *analyzeInput) traceQL() string {
	names := make([]string, 0, len(i.Functions))
	for _, function := range i.Functions {
		names = append(names, "name = "+strconv.Quote(function))
	}
	service := "resource.service.name = " + strconv.Quote(i.ServiceName)
	query := fmt.Sprintf("{ %s && (%s) }", service, strings.Join(names, " || "))
	if i.MinRequestMS > 0 {
		query += fmt.Sprintf(" && { %s && duration >= %s }", service, traceQLDuration(i.MinRequestMS))
	}
	return query
}

func traceQLDuration(milliseconds float64) string {
	return strconv.FormatInt(int64(milliseconds*1000), 10) + "us"
}

func (s *service) analyze(ctx context.Context, _ *mcp.CallToolRequest, input analyzeInput) (*mcp.CallToolResult, analyzeOutput, error) {
	output := analyzeOutput{Functions: []FunctionTiming{}}
	if input.ServiceName == "" || len(input.Functions) == 0 || len(input.Functions) > maxFunctionsPerRule {
		return nil, output, fmt.Errorf("service_name and 1 to %d functions are required", maxFunctionsPerRule)
	}
	found, note, err := s.searchTraces(ctx, input.traceQL(), &input.traceWindow, input.MaxTraces)
	if err != nil {
		return nil, output, err
	}
	output.Note = note
	traces := make([]analyzedTrace, 0, len(found))
	for _, summary := range found {
		spans, err := s.tempo.trace(ctx, summary.TraceID)
		if err != nil {
			output.TraceErrors = append(output.TraceErrors, err.Error())
			continue
		}
		traces = append(traces, analyzedTrace{id: summary.TraceID, spans: spans})
	}
	output.TracesAnalyzed = len(traces)
	output.Functions = analyzeFunctions(traces, input.ServiceName, input.Functions, s.tempo.includeValues)
	if rare := functionsWithRareSlowCalls(output.Functions); len(rare) != 0 {
		output.Note = strings.TrimSpace(output.Note + fmt.Sprintf(rareValueNote, strings.Join(rare, ", ")))
	}
	output.NotCalled = functionsWithoutSpans(input.Functions, output.Functions)
	return nil, output, nil
}

func functionsWithRareSlowCalls(measured []FunctionTiming) []string {
	var rare []string
	for i := range measured {
		if measured[i].needsMoreCalls {
			rare = append(rare, measured[i].Function)
		}
	}
	return rare
}

func functionsWithoutSpans(requested []string, measured []FunctionTiming) []string {
	seen := make(map[string]bool, len(measured))
	for i := range measured {
		seen[measured[i].Function] = true
	}
	var missing []string
	for _, function := range requested {
		if !seen[function] {
			missing = append(missing, function)
		}
	}
	return missing
}
