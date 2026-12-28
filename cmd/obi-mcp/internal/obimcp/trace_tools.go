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
)

func (s *service) addTraceTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "find_traces",
		Description: "Search recent traces of a service, for a baseline or for evidence. New traces can take about a minute to become searchable, so search again before you conclude that there are none.",
		Annotations: readOnly("Find traces"),
	}, s.findTraces)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_trace",
		Description: "Read one trace as a depth-first list of spans.",
		Annotations: readOnly("Get trace"),
	}, s.getTrace)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "analyze_functions",
		Description: "Measure instrumented functions across recent traces: duration, self time, errors and share of the enclosing request, largest share first. New traces can take about a minute to become searchable, so search again before you conclude that there are none.",
		Annotations: readOnly("Analyze functions"),
	}, s.analyze)
}

type findTracesInput struct {
	ServiceName   string  `json:"service_name" jsonschema:"OpenTelemetry service name from list_services"`
	SpanName      string  `json:"span_name,omitempty" jsonschema:"exact span name; for an instrumented function this is its full name"`
	MinDurationMS float64 `json:"min_duration_ms,omitempty" jsonschema:"only spans at least this long"`
	ErrorsOnly    bool    `json:"errors_only,omitempty"`
	SinceMinutes  int     `json:"since_minutes,omitempty" jsonschema:"how far back to search; 15 by default"`
	Limit         int     `json:"limit,omitempty" jsonschema:"10 by default and at most 50"`
}

type findTracesOutput struct {
	Traces []TraceSummary `json:"traces"`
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

func sinceMinutes(minutes int) time.Duration {
	return time.Duration(boundedDefault(minutes, defaultSinceMinutes, maxSinceMinutes)) * time.Minute
}

func (s *service) findTraces(ctx context.Context, _ *mcp.CallToolRequest, input findTracesInput) (*mcp.CallToolResult, findTracesOutput, error) {
	if input.ServiceName == "" {
		return nil, findTracesOutput{}, errors.New("service_name is required")
	}
	traces, err := s.tempo.search(ctx, searchQuery{
		traceQL: input.traceQL(),
		since:   sinceMinutes(input.SinceMinutes),
		limit:   boundedDefault(input.Limit, defaultTraceLimit, maxTraceLimit),
	})
	return nil, findTracesOutput{Traces: traces}, err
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
	ServiceName  string   `json:"service_name" jsonschema:"OpenTelemetry service name from list_services"`
	Functions    []string `json:"functions" jsonschema:"instrumented functions; 1 to 10"`
	SinceMinutes int      `json:"since_minutes,omitempty" jsonschema:"how far back to look; 15 by default"`
	MinRequestMS float64  `json:"min_request_ms,omitempty" jsonschema:"only traces where a span of the service took at least this long; use it to separate slow requests from normal ones"`
	MaxTraces    int      `json:"max_traces,omitempty" jsonschema:"10 by default and at most 50"`
}

type analyzeOutput struct {
	TracesAnalyzed int              `json:"traces_analyzed"`
	Functions      []FunctionTiming `json:"functions"`
	NotCalled      []string         `json:"functions_without_spans,omitempty" jsonschema:"not called in the analyzed traces, or not attached"`
	TraceErrors    []string         `json:"trace_errors,omitempty"`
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
	found, err := s.tempo.search(ctx, searchQuery{
		traceQL: input.traceQL(),
		since:   sinceMinutes(input.SinceMinutes),
		limit:   boundedDefault(input.MaxTraces, defaultTraceLimit, maxTraceLimit),
	})
	if err != nil {
		return nil, output, err
	}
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
	output.Functions = analyzeFunctions(traces, input.ServiceName, input.Functions)
	output.NotCalled = functionsWithoutSpans(input.Functions, output.Functions)
	return nil, output, nil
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
