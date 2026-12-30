// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"regexp"
	"slices"
)

// The web page names slow values by the same rule, in pkg/liveprober/ui/static/timing.js.
const (
	minSimilarCalls = 3
	minSlowdown     = 3
	minMainShare    = 0.2

	fastestTenth = 0.1
	slowestTenth = 0.9
)

var argumentPattern = regexp.MustCompile(`^arg\d+$`)

// SlowValue is an argument value whose calls are clearly slower than all others.
type SlowValue struct {
	Argument      string  `json:"argument" jsonschema:"argument name, as in the attributes of get_trace"`
	Value         string  `json:"value"`
	Calls         int     `json:"calls" jsonschema:"calls that had this value"`
	MedianMS      float64 `json:"median_ms" jsonschema:"median duration of the calls that had this value"`
	OtherMedianMS float64 `json:"other_median_ms" jsonschema:"median duration of the other calls"`
}

type argumentValue struct{ name, value string }

// findSlowValue also reports whether a value looks slow in too few calls to be sure.
func findSlowValue(calls []*Span) (*SlowValue, bool) {
	having := map[argumentValue]int{}
	for _, call := range calls {
		for name, value := range call.Attributes {
			if argumentPattern.MatchString(name) {
				having[argumentValue{name, value}]++
			}
		}
	}

	var best *SlowValue
	var bestSlowdown float64
	rare := false
	for argument, count := range having {
		if len(calls)-count < minSimilarCalls {
			continue
		}
		candidate, slowdown := compareValue(calls, argument)
		if slowdown < minSlowdown {
			continue
		}
		if count < minSimilarCalls {
			rare = true
			continue
		}
		if slowdown > bestSlowdown || (slowdown == bestSlowdown && candidate.Argument < best.Argument) {
			best, bestSlowdown = candidate, slowdown
		}
	}
	return best, best == nil && rare
}

// compareValue returns how many times slower even the fast calls with the value are than the slow calls without it.
func compareValue(calls []*Span, argument argumentValue) (*SlowValue, float64) {
	var with, without []float64
	for _, call := range calls {
		if value, ok := call.Attributes[argument.name]; ok && value == argument.value {
			with = append(with, call.DurationMS)
		} else {
			without = append(without, call.DurationMS)
		}
	}
	const shortestMS = 0.001
	slowdown := quantile(with, fastestTenth) / max(quantile(without, slowestTenth), shortestMS)
	return &SlowValue{
		Argument: argument.name, Value: argument.value, Calls: len(with),
		MedianMS: median(with), OtherMedianMS: median(without),
	}, slowdown
}

func quantile(values []float64, q float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	return sorted[min(len(sorted)-1, int(q*float64(len(sorted))))]
}
