// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"cmp"
	"math"
	"slices"
)

const maxEvidenceTraces = 3

// FunctionTiming summarizes one instrumented function across the analyzed traces.
type FunctionTiming struct {
	Function        string   `json:"function"`
	Calls           int      `json:"calls"`
	Traces          int      `json:"traces"`
	Errors          int      `json:"errors"`
	MedianMS        float64  `json:"median_ms"`
	MaxMS           float64  `json:"max_ms"`
	MedianSelfMS    float64  `json:"median_self_ms" jsonschema:"duration not covered by child spans"`
	MedianShare     float64  `json:"median_share_of_request" jsonschema:"fraction of the enclosing request spent in this function, summed over its calls; 0 when calls have no enclosing request"`
	SlowestTraceIDs []string `json:"slowest_trace_ids"`

	SlowValue *SlowValue `json:"slow_value,omitempty" jsonschema:"argument value whose calls are clearly slower than the others; only with -include-values"`

	// needsMoreCalls tells that a value looks slow, in too few calls to be sure.
	needsMoreCalls bool
}

type analyzedTrace struct {
	id    string
	spans []Span
}

type functionSamples struct {
	durations, self, shares []float64
	errors                  int
	traces                  []traceDuration
	calls                   []*Span
}

type traceDuration struct {
	id       string
	duration float64
}

// analyzeFunctions expects span names to equal function names, as instrument sets them.
// It names slow values only when values can be shown.
func analyzeFunctions(traces []analyzedTrace, service string, functions []string, includeValues bool) []FunctionTiming {
	samples := make(map[string]*functionSamples, len(functions))
	for _, function := range functions {
		samples[function] = &functionSamples{}
	}
	for i := range traces {
		collectSamples(&traces[i], service, samples)
	}
	timings := make([]FunctionTiming, 0, len(functions))
	for function, sample := range samples {
		if len(sample.durations) != 0 {
			timing := sample.summarize(function)
			if includeValues {
				var rare bool
				timing.SlowValue, rare = findSlowValue(sample.calls)
				timing.needsMoreCalls = rare && sample.canDominate()
			}
			timings = append(timings, timing)
		}
	}
	slices.SortFunc(timings, func(a, b FunctionTiming) int {
		return cmp.Or(cmp.Compare(b.MedianShare, a.MedianShare), cmp.Compare(b.MedianMS, a.MedianMS), cmp.Compare(a.Function, b.Function))
	})
	return timings
}

func collectSamples(trace *analyzedTrace, service string, samples map[string]*functionSamples) {
	byID := make(map[string]*Span, len(trace.spans))
	children := make(map[string][]*Span, len(trace.spans))
	for i := range trace.spans {
		span := &trace.spans[i]
		byID[span.id] = span
		children[span.parent] = append(children[span.parent], span)
	}
	longest := map[string]float64{}
	shares := map[string]float64{}
	for i := range trace.spans {
		span := &trace.spans[i]
		sample := samples[span.Name]
		if sample == nil || span.Service != service {
			continue
		}
		sample.durations = append(sample.durations, span.DurationMS)
		sample.calls = append(sample.calls, span)
		sample.self = append(sample.self, selfTime(span, children[span.id]))
		if span.Error {
			sample.errors++
		}
		longest[span.Name] = max(longest[span.Name], span.DurationMS)
		if request := enclosingRequest(span, byID); request != span && request.DurationMS > 0 && !hasSameNameAncestor(span, byID) {
			shares[span.Name] += span.DurationMS / request.DurationMS
		}
	}
	for name, duration := range longest {
		sample := samples[name]
		sample.traces = append(sample.traces, traceDuration{id: trace.id, duration: duration})
		sample.shares = append(sample.shares, shares[name])
	}
}

// enclosingRequest returns the outermost ancestor that belongs to the same service.
func enclosingRequest(span *Span, byID map[string]*Span) *Span {
	current := span
	for range byID {
		parent := byID[current.parent]
		if parent == nil || parent.Service != span.Service {
			break
		}
		current = parent
	}
	return current
}

// hasSameNameAncestor keeps recursive calls from counting the same time twice.
func hasSameNameAncestor(span *Span, byID map[string]*Span) bool {
	current := byID[span.parent]
	for range byID {
		if current == nil || current.Service != span.Service {
			return false
		}
		if current.Name == span.Name {
			return true
		}
		current = byID[current.parent]
	}
	return false
}

func selfTime(span *Span, children []*Span) float64 {
	covered, cursor := int64(0), span.start
	ordered := slices.SortedFunc(slices.Values(children), func(a, b *Span) int { return cmp.Compare(a.start, b.start) })
	for _, child := range ordered {
		start, end := max(child.start, cursor), min(child.end, span.end)
		if end > start {
			covered += end - start
			cursor = end
		}
	}
	return milliseconds(span.end - span.start - covered)
}

func (s *functionSamples) summarize(function string) FunctionTiming {
	slices.SortFunc(s.traces, func(a, b traceDuration) int { return cmp.Compare(b.duration, a.duration) })
	evidence := make([]string, 0, maxEvidenceTraces)
	for _, trace := range s.traces[:min(maxEvidenceTraces, len(s.traces))] {
		evidence = append(evidence, trace.id)
	}
	return FunctionTiming{
		Function: function, Calls: len(s.durations), Traces: len(s.traces), Errors: s.errors,
		MedianMS: median(s.durations), MaxMS: slices.Max(s.durations), MedianSelfMS: median(s.self),
		MedianShare: math.Round(median(s.shares)*1000) / 1000, SlowestTraceIDs: evidence,
	}
}

// canDominate tells whether the function took a large part of any request. Without a request, it can.
func (s *functionSamples) canDominate() bool {
	largest := slices.Max(s.shares)
	return largest == 0 || largest >= minMainShare
}

func median(values []float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}
