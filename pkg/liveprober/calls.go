// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
)

const (
	maxRecentCalls  = 100
	maxSlowestCalls = 20
	// maxClockError is how far the wall clock can move before the times of calls follow it.
	maxClockError = 100 * time.Millisecond
)

// Call is one completed call of a function that has a dynamic span.
type Call struct {
	Sequence   uint64    `json:"sequence"`
	EndedAt    time.Time `json:"ended_at"`
	DurationNS int64     `json:"duration_ns"`
	TraceID    string    `json:"trace_id,omitempty"`
	// Root tells that the call belongs to no request, or started its own trace because OBI knew nothing around it.
	Root bool `json:"root,omitempty"`
	// CPUNS is the time on the CPU while the call's own span was the current one. It is
	// known only while a profiler sends its samples, and for calls that they cover.
	CPUNS *int64 `json:"cpu_ns,omitempty"`
	// Values holds the captured arguments and results by name, such as arg0.
	Values map[string]string `json:"values,omitempty"`

	spanID trace.SpanID
}

// FunctionCalls holds the latest calls of one function in one process. It is kept
// only while the function's span probe is attached.
type FunctionCalls struct {
	ProbeResult

	Since time.Time `json:"since"`
	// Count is the number of calls that completed since then.
	Count   uint64 `json:"count"`
	Recent  []Call `json:"recent"`
	Slowest []Call `json:"slowest"`
}

// callLog has its own lock, so that recording a call never waits for a probe to attach.
type callLog struct {
	mu     sync.Mutex
	probes map[uint64]*probeCalls
	// booted is the wall time at which the monotonic clock of the spans was zero.
	booted time.Time
}

type probeCalls struct {
	since time.Time
	count uint64
	// recent is a ring once it is full. The call with sequence n is at index n modulo its size.
	recent []Call
	// slowest is sorted by descending duration.
	slowest []Call
}

func newCallLog() *callLog { return &callLog{probes: map[uint64]*probeCalls{}} }

// wallTime converts a monotonic time. Converting each one on its own, as measured does, moves it by
// the time between reading both clocks, so that nested calls would no longer end inside each other.
func (l *callLog) wallTime(monotonicNS int64, measured time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	sinceBoot := time.Duration(monotonicNS)
	if measured.Sub(l.booted.Add(sinceBoot)).Abs() > maxClockError {
		l.booted = measured.Add(-sinceBoot)
	}
	return l.booted.Add(sinceBoot)
}

func (l *callLog) open(cookie uint64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.probes[cookie] = &probeCalls{since: now}
}

// attached restarts the observation once every later call is seen.
func (l *callLog) attached(cookie uint64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if probe := l.probes[cookie]; probe != nil && probe.count == 0 {
		probe.since = now
	}
}

func (l *callLog) close(cookie uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.probes, cookie)
}

func (l *callLog) add(cookie uint64, call Call) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if probe := l.probes[cookie]; probe != nil {
		probe.add(call)
	}
}

func (p *probeCalls) add(call Call) {
	call.Sequence = p.count
	p.count++
	if len(p.recent) < maxRecentCalls {
		p.recent = append(p.recent, call)
	} else {
		p.recent[call.Sequence%maxRecentCalls] = call
	}

	position, _ := slices.BinarySearchFunc(p.slowest, call, func(a, b Call) int {
		return cmp.Compare(b.DurationNS, a.DurationNS)
	})
	if position == maxSlowestCalls {
		return
	}
	if len(p.slowest) == maxSlowestCalls {
		p.slowest = p.slowest[:maxSlowestCalls-1]
	}
	p.slowest = slices.Insert(p.slowest, position, call)
}

// fill copies the calls into result, with the newest one first.
func (l *callLog) fill(cookie uint64, result *FunctionCalls) {
	l.mu.Lock()
	defer l.mu.Unlock()
	result.Recent, result.Slowest = []Call{}, []Call{}
	probe := l.probes[cookie]
	if probe == nil {
		return
	}
	result.Since, result.Count = probe.since, probe.count
	result.Recent = append(result.Recent, probe.recent...)
	slices.SortFunc(result.Recent, func(a, b Call) int { return cmp.Compare(b.Sequence, a.Sequence) })
	result.Slowest = append(result.Slowest, probe.slowest...)
}

// ObserveCall records a completed call of the probe that the cookie identifies.
func (m *Manager) ObserveCall(cookie uint64, span *request.Span) {
	timings := span.Timings()
	call := Call{EndedAt: m.calls.wallTime(span.End, timings.End), DurationNS: span.End - span.Start, spanID: span.SpanID}
	if span.TraceID.IsValid() {
		call.TraceID = span.TraceID.String()
		call.Root = !span.ParentSpanID.IsValid()
	}
	if span.CustomSpan != nil {
		call.Root = call.Root || span.CustomSpan.OutsideRequest
		// The exporters own the original map.
		call.Values = maps.Clone(span.CustomSpan.Attrs)
		maps.DeleteFunc(call.Values, func(name, _ string) bool { return strings.HasPrefix(name, "probe.") })
	}
	m.calls.add(cookie, call)
}

// ListCalls returns the latest calls of the functions with spans. An empty function selects all of them.
func (m *Manager) ListCalls(criteria services.GlobDefinitionCriteria, function string) []FunctionCalls {
	m.mu.Lock()
	defer m.mu.Unlock()
	results := []FunctionCalls{}
	for key, attachment := range m.dynamic {
		if function != "" && key.function != function {
			continue
		}
		if len(criteria) != 0 && (m.matches[key.pid] == nil || !m.matches[key.pid](criteria)) {
			continue
		}
		result := FunctionCalls{ProbeResult: attachment.result}
		m.calls.fill(attachment.cookie, &result)
		if m.serviceLocked(key.pid).language == svc.InstrumentableGolang.String() {
			// Only the Go probes tell the profiler which dynamic span is the current one.
			batches := m.profiles.of(key.pid, m.now())
			fillCPUTime(result.Recent, batches)
			fillCPUTime(result.Slowest, batches)
		}
		results = append(results, result)
	}
	slices.SortFunc(results, func(a, b FunctionCalls) int {
		return cmp.Or(cmp.Compare(a.PID, b.PID), cmp.Compare(a.Function, b.Function))
	})
	return results
}

func withoutValues(functions []FunctionCalls) {
	for i := range functions {
		for _, calls := range [][]Call{functions[i].Recent, functions[i].Slowest} {
			for j := range calls {
				calls[j].Values = nil
			}
		}
	}
}
