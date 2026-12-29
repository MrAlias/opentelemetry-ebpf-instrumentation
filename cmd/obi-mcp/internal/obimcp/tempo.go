// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	redactedValue     = "[withheld]"
	maxAttributeBytes = 256
	otlpStatusError   = "STATUS_CODE_ERROR"

	// Without this hint, Tempo returns the first traces that it finds instead of the newest.
	mostRecentHint = " with (most_recent=true)"

	// Tempo leaves out the last seconds, and fails when a search starts exactly where they begin.
	emptyRangeError = "start must be before end"
)

var (
	traceIDPattern       = regexp.MustCompile(`^[0-9a-fA-F]{1,32}$`)
	capturedValuePattern = regexp.MustCompile(`^(arg|return)\d+$`)
)

// TraceSummary is one search hit.
type TraceSummary struct {
	TraceID     string  `json:"trace_id"`
	RootService string  `json:"root_service,omitempty"`
	RootName    string  `json:"root_name,omitempty"`
	StartTime   string  `json:"start_time"`
	DurationMS  float64 `json:"duration_ms"`

	start time.Time
}

// Span is one span of a trace, listed depth first.
type Span struct {
	Depth      int               `json:"depth"`
	Service    string            `json:"service"`
	Name       string            `json:"name"`
	OffsetMS   float64           `json:"offset_ms" jsonschema:"start time relative to the start of the trace"`
	DurationMS float64           `json:"duration_ms"`
	Error      bool              `json:"error,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`

	id, parent string
	start, end int64
}

type tempoClient struct {
	base          string
	http          *http.Client
	includeValues bool
}

type searchQuery struct {
	traceQL string
	start   time.Time
	limit   int
}

// search returns the newest traces that started after query.start, newest first.
func (c *tempoClient) search(ctx context.Context, query searchQuery) ([]TraceSummary, error) {
	traces, err := c.searchFrom(ctx, query, query.start)
	if err != nil && strings.Contains(err.Error(), emptyRangeError) {
		return c.searchFrom(ctx, query, query.start.Add(-time.Second))
	}
	return traces, err
}

func (c *tempoClient) searchFrom(ctx context.Context, query searchQuery, start time.Time) ([]TraceSummary, error) {
	values := url.Values{
		"q":     {query.traceQL + mostRecentHint},
		"limit": {strconv.Itoa(query.limit)},
		"start": {strconv.FormatInt(start.Unix(), 10)},
		"end":   {strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 10)},
	}
	var response struct {
		Traces []struct {
			TraceID           string  `json:"traceID"`
			RootServiceName   string  `json:"rootServiceName"`
			RootTraceName     string  `json:"rootTraceName"`
			StartTimeUnixNano string  `json:"startTimeUnixNano"`
			DurationMS        float64 `json:"durationMs"`
		} `json:"traces"`
	}
	if err := doJSON(ctx, c.http, http.MethodGet, c.base+"/api/search?"+values.Encode(), nil, &response); err != nil {
		return nil, fmt.Errorf("searching Tempo: %w", err)
	}
	traces := make([]TraceSummary, 0, len(response.Traces))
	for _, trace := range response.Traces {
		nanoseconds, _ := strconv.ParseInt(trace.StartTimeUnixNano, 10, 64)
		start := time.Unix(0, nanoseconds)
		// Tempo compares whole seconds, and includes traces that were already running.
		if start.Before(query.start) {
			continue
		}
		traces = append(traces, TraceSummary{
			TraceID: trace.TraceID, RootService: trace.RootServiceName, RootName: trace.RootTraceName,
			StartTime: start.UTC().Format(time.RFC3339Nano), DurationMS: trace.DurationMS, start: start,
		})
	}
	slices.SortStableFunc(traces, func(a, b TraceSummary) int { return b.start.Compare(a.start) })
	return traces, nil
}

type otlpAttribute struct {
	Key   string                     `json:"key"`
	Value map[string]json.RawMessage `json:"value"`
}

func (a *otlpAttribute) text() string {
	for _, raw := range a.Value {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
		return string(raw)
	}
	return ""
}

type otlpSpan struct {
	SpanID            string          `json:"spanId"`
	ParentSpanID      string          `json:"parentSpanId"`
	Name              string          `json:"name"`
	StartTimeUnixNano string          `json:"startTimeUnixNano"`
	EndTimeUnixNano   string          `json:"endTimeUnixNano"`
	Attributes        []otlpAttribute `json:"attributes"`
	Status            struct {
		Code string `json:"code"`
	} `json:"status"`
}

type otlpTrace struct {
	Trace struct {
		ResourceSpans []struct {
			Resource struct {
				Attributes []otlpAttribute `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Spans []otlpSpan `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	} `json:"trace"`
}

func (c *tempoClient) trace(ctx context.Context, id string) ([]Span, error) {
	if !traceIDPattern.MatchString(id) {
		return nil, errors.New("trace_id must be a hexadecimal trace ID")
	}
	var response otlpTrace
	if err := doJSON(ctx, c.http, http.MethodGet, c.base+"/api/v2/traces/"+id, nil, &response); err != nil {
		return nil, fmt.Errorf("reading trace %s: %w", id, err)
	}
	var spans []Span
	for _, resource := range response.Trace.ResourceSpans {
		service := ""
		for i := range resource.Resource.Attributes {
			if resource.Resource.Attributes[i].Key == "service.name" {
				service = resource.Resource.Attributes[i].text()
			}
		}
		for _, scope := range resource.ScopeSpans {
			for i := range scope.Spans {
				spans = append(spans, c.convertSpan(service, &scope.Spans[i]))
			}
		}
	}
	if len(spans) == 0 {
		return nil, fmt.Errorf("trace %s not found; new traces take a while to become readable", id)
	}
	return orderSpans(spans), nil
}

func (c *tempoClient) convertSpan(service string, source *otlpSpan) Span {
	start, _ := strconv.ParseInt(source.StartTimeUnixNano, 10, 64)
	end, _ := strconv.ParseInt(source.EndTimeUnixNano, 10, 64)
	span := Span{
		Service: service, Name: source.Name, DurationMS: milliseconds(end - start),
		Error: source.Status.Code == otlpStatusError,
		id:    normalizeSpanID(source.SpanID), parent: normalizeSpanID(source.ParentSpanID),
		start: start, end: end,
	}
	if len(source.Attributes) != 0 {
		span.Attributes = make(map[string]string, len(source.Attributes))
	}
	for i := range source.Attributes {
		attribute := &source.Attributes[i]
		value := attribute.text()
		if capturedValuePattern.MatchString(attribute.Key) && !c.includeValues {
			value = redactedValue
		}
		span.Attributes[attribute.Key] = truncate(value, maxAttributeBytes)
	}
	return span
}

// normalizeSpanID accepts the base64 IDs of protobuf JSON and the hex IDs of OTLP JSON.
func normalizeSpanID(id string) string {
	const hexSpanIDLength = 16
	if len(id) == hexSpanIDLength {
		return id
	}
	if data, err := base64.StdEncoding.DecodeString(id); err == nil {
		return hex.EncodeToString(data)
	}
	return id
}

func orderSpans(spans []Span) []Span {
	slices.SortStableFunc(spans, func(a, b Span) int { return cmp.Compare(a.start, b.start) })
	known := make(map[string]bool, len(spans))
	for i := range spans {
		known[spans[i].id] = true
	}
	children := make(map[string][]int, len(spans))
	var roots []int
	for i := range spans {
		if parent := spans[i].parent; parent != spans[i].id && known[parent] {
			children[parent] = append(children[parent], i)
		} else {
			roots = append(roots, i)
		}
	}
	origin := spans[0].start
	ordered := make([]Span, 0, len(spans))
	visited := make([]bool, len(spans))
	var visit func(index, depth int)
	visit = func(index, depth int) {
		if visited[index] {
			return
		}
		visited[index] = true
		span := spans[index]
		span.Depth = depth
		span.OffsetMS = milliseconds(span.start - origin)
		ordered = append(ordered, span)
		for _, child := range children[span.id] {
			visit(child, depth+1)
		}
	}
	for _, root := range roots {
		visit(root, 0)
	}
	return ordered
}

func milliseconds(nanoseconds int64) float64 {
	return float64(time.Duration(nanoseconds).Microseconds()) / 1000
}

func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[:limit], "") + "..."
}
