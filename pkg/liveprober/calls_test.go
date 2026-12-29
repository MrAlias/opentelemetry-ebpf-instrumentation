// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
)

func getJSON(t *testing.T, m *Manager, path string, result any) {
	t.Helper()
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation"+path, nil))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), result))
}

func observedCall(duration time.Duration) *request.Span {
	return &request.Span{
		RequestStart: 1, Start: 1, End: 1 + duration.Nanoseconds(),
		CustomSpan: &request.CustomSpan{Attrs: map[string]string{"arg0": "FROG20", "probe.id": "api/rule"}},
	}
}

func TestCallLogKeepsNewestAndSlowest(t *testing.T) {
	log := newCallLog()
	log.open(1, time.Now())
	const total = maxRecentCalls + 30
	for i := range total {
		// The slowest calls are the oldest ones.
		log.add(1, Call{DurationNS: int64(total - i)})
	}
	log.add(2, Call{DurationNS: 1})

	var result FunctionCalls
	log.fill(1, &result)
	require.Equal(t, uint64(total), result.Count)
	require.Len(t, result.Recent, maxRecentCalls)
	require.Equal(t, uint64(total-1), result.Recent[0].Sequence)
	require.Equal(t, uint64(total-maxRecentCalls), result.Recent[maxRecentCalls-1].Sequence)
	require.Len(t, result.Slowest, maxSlowestCalls)
	for i, call := range result.Slowest {
		require.Equal(t, int64(total-i), call.DurationNS)
	}
}

func TestCallTimesKeepTheirDistance(t *testing.T) {
	log := newCallLog()
	wall := time.Unix(1000, 0)
	first := log.wallTime(500, wall)
	require.Equal(t, wall, first)
	// The second conversion read the clocks further apart.
	require.Equal(t, first.Add(10), log.wallTime(510, wall.Add(time.Millisecond)))
	require.Equal(t, wall.Add(time.Hour), log.wallTime(520, wall.Add(time.Hour)))
}

func TestCallsOverHTTP(t *testing.T) {
	m, _ := dynamicManager(t)
	_, err := m.ApplyRule("rule", ruleFor(t, "main.one"))
	require.NoError(t, err)
	cookie := m.dynamic[dynamicKey{pid: 123, function: "main.one"}].cookie
	m.ObserveCall(cookie, observedCall(time.Second))

	type body struct {
		Functions []FunctionCalls `json:"functions"`
	}
	var got body
	getJSON(t, m, "/calls?function=main.one", &got)
	require.Len(t, got.Functions, 1)
	require.Equal(t, uint64(1), got.Functions[0].Count)
	require.Equal(t, time.Second.Nanoseconds(), got.Functions[0].Recent[0].DurationNS)
	require.Equal(t, map[string]string{"arg0": "FROG20"}, got.Functions[0].Recent[0].Values)

	got = body{}
	getJSON(t, m, "/calls?values=false", &got)
	require.Empty(t, got.Functions[0].Recent[0].Values)
	require.Empty(t, got.Functions[0].Slowest[0].Values)

	got = body{}
	getJSON(t, m, "/calls?function=main.two", &got)
	require.Empty(t, got.Functions)

	got = body{}
	getJSON(t, m, "/calls?service="+url.QueryEscape(`[{"target_pids":[999]}]`), &got)
	require.Empty(t, got.Functions)

	require.NoError(t, m.DeleteRule("rule"))
	require.Empty(t, m.calls.probes, "values must not outlive the probe that captured them")
}
