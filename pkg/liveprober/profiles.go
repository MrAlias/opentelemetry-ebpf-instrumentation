// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/pdata/pprofile/pprofileotlp"

	"go.opentelemetry.io/obi/pkg/appolly/services"
)

const (
	// profileRetention is the time for which received profiles are kept.
	profileRetention = 2 * time.Minute
	// maxProfileStacks limits the distinct stacks that one process returns, the most frequent first.
	maxProfileStacks = 2000
	// maxProfileBatchStacks limits the distinct stacks that one export stores for a process.
	maxProfileBatchStacks = 10000
	maxProfileBytes       = 32 << 20
	profilesPath          = "/v1development/profiles"
)

// ProfiledFunction is a function as the profiler names it.
type ProfiledFunction struct {
	Name string `json:"name"`
	File string `json:"file,omitempty"`
}

// ProfiledStack is a call stack that was seen on the CPU.
type ProfiledStack struct {
	// Frames index the functions, from the innermost one outwards.
	Frames  []int  `json:"frames"`
	Samples uint64 `json:"samples"`
}

// CPUProfile describes what a process recently ran on the CPU.
type CPUProfile struct {
	PID int `json:"pid"`
	// PeriodNS is the CPU time that one sample stands for.
	PeriodNS  int64              `json:"period_ns"`
	Since     time.Time          `json:"since"`
	Until     time.Time          `json:"until"`
	Samples   uint64             `json:"samples"`
	Functions []ProfiledFunction `json:"functions"`
	Stacks    []ProfiledStack    `json:"stacks"`
}

type sampledStack struct {
	functions []ProfiledFunction
	samples   uint64
}

// profileBatch holds the samples that one export has for one process.
type profileBatch struct {
	pid      int
	received time.Time
	since    time.Time
	until    time.Time
	periodNS int64
	stacks   map[string]*sampledStack
	// spans counts the samples taken while each span was the current one.
	spans map[pcommon.SpanID]uint64
}

type profileStore struct {
	mu      sync.Mutex
	batches []*profileBatch
	// received is the time of the last export, even if it had no samples of the observed processes.
	received time.Time
}

func (s *profileStore) add(batches []*profileBatch, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	s.received = now
	s.batches = append(s.batches, batches...)
}

func (s *profileStore) pruneLocked(now time.Time) {
	s.batches = slices.DeleteFunc(s.batches, func(b *profileBatch) bool { return now.Sub(b.received) > profileRetention })
}

func (s *profileStore) remove(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = slices.DeleteFunc(s.batches, func(b *profileBatch) bool { return b.pid == pid })
}

// active tells whether a profiler has sent data recently.
func (s *profileStore) active(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.received.IsZero() && now.Sub(s.received) <= profileRetention
}

// of returns the retained batches of a process. Batches do not change once they are stored.
func (s *profileStore) of(pid int, now time.Time) []*profileBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	var batches []*profileBatch
	for _, batch := range s.batches {
		if batch.pid == pid {
			batches = append(batches, batch)
		}
	}
	return batches
}

// newProfileBatches reads the CPU samples of the processes that keep selects.
func newProfileBatches(profiles pprofile.Profiles, now time.Time, keep func(pid int) bool) []*profileBatch {
	dictionary := profiles.Dictionary()
	var batches []*profileBatch
	for _, resource := range profiles.ResourceProfiles().All() {
		value, ok := resource.Resource().Attributes().Get("process.pid")
		if !ok || !keep(int(value.Int())) {
			continue
		}
		batch := &profileBatch{
			pid: int(value.Int()), received: now,
			stacks: map[string]*sampledStack{}, spans: map[pcommon.SpanID]uint64{},
		}
		for _, scope := range resource.ScopeProfiles().All() {
			for _, profile := range scope.Profiles().All() {
				batch.add(dictionary, profile)
			}
		}
		if batch.periodNS > 0 {
			batches = append(batches, batch)
		}
	}
	return batches
}

func (b *profileBatch) add(dictionary pprofile.ProfilesDictionary, profile pprofile.Profile) {
	// The profiler reports time off the CPU as a profile without a period.
	if profile.Period() <= 0 || dictionaryString(dictionary, profile.PeriodType().TypeStrindex()) != "cpu" {
		return
	}
	b.periodNS = profile.Period()
	since := profile.Time().AsTime()
	until := since.Add(time.Duration(profile.DurationNano()))
	if b.since.IsZero() || since.Before(b.since) {
		b.since = since
	}
	if until.After(b.until) {
		b.until = until
	}
	for _, sample := range profile.Samples().All() {
		count := uint64(max(sample.TimestampsUnixNano().Len(), 1))
		if index := int(sample.LinkIndex()); index > 0 && index < dictionary.LinkTable().Len() {
			b.spans[dictionary.LinkTable().At(index).SpanID()] += count
		}
		b.addStack(stackFunctions(dictionary, int(sample.StackIndex())), count)
	}
}

func (b *profileBatch) addStack(functions []ProfiledFunction, count uint64) {
	key := stackKey(functions)
	if stack := b.stacks[key]; stack != nil {
		stack.samples += count
		return
	}
	if len(b.stacks) < maxProfileBatchStacks {
		b.stacks[key] = &sampledStack{functions: functions, samples: count}
	}
}

func stackKey(functions []ProfiledFunction) string {
	var key strings.Builder
	for _, function := range functions {
		key.WriteString(function.Name)
		key.WriteByte(0)
		key.WriteString(function.File)
		key.WriteByte(0)
	}
	return key.String()
}

func dictionaryString(dictionary pprofile.ProfilesDictionary, index int32) string {
	if index < 0 || int(index) >= dictionary.StringTable().Len() {
		return ""
	}
	return dictionary.StringTable().At(int(index))
}

// stackFunctions leaves out frames that the profiler could not name.
func stackFunctions(dictionary pprofile.ProfilesDictionary, index int) []ProfiledFunction {
	functions := []ProfiledFunction{}
	if index < 0 || index >= dictionary.StackTable().Len() {
		return functions
	}
	for _, location := range dictionary.StackTable().At(index).LocationIndices().All() {
		if location < 0 || int(location) >= dictionary.LocationTable().Len() {
			continue
		}
		for _, line := range dictionary.LocationTable().At(int(location)).Lines().All() {
			if line.FunctionIndex() < 0 || int(line.FunctionIndex()) >= dictionary.FunctionTable().Len() {
				continue
			}
			function := dictionary.FunctionTable().At(int(line.FunctionIndex()))
			if name := dictionaryString(dictionary, function.NameStrindex()); name != "" {
				functions = append(functions, ProfiledFunction{Name: name, File: dictionaryString(dictionary, function.FilenameStrindex())})
			}
		}
	}
	return functions
}

// ObserveProfiles keeps the CPU samples of the processes that OBI observes.
func (m *Manager) ObserveProfiles(profiles pprofile.Profiles) {
	m.mu.Lock()
	observed := make(map[int]bool, len(m.targets))
	for pid := range m.targets {
		observed[pid] = true
	}
	now := m.now()
	m.mu.Unlock()
	m.profiles.add(newProfileBatches(profiles, now, func(pid int) bool { return observed[pid] }), now)
}

// ListProfiles returns what the selected processes recently ran on the CPU.
func (m *Manager) ListProfiles(criteria services.GlobDefinitionCriteria) []CPUProfile {
	m.mu.Lock()
	var pids []int
	for pid := range m.targets {
		if len(criteria) == 0 || (m.matches[pid] != nil && m.matches[pid](criteria)) {
			pids = append(pids, pid)
		}
	}
	now := m.now()
	m.mu.Unlock()
	slices.Sort(pids)

	profiles := []CPUProfile{}
	for _, pid := range pids {
		if batches := m.profiles.of(pid, now); len(batches) > 0 {
			profiles = append(profiles, mergeProfiles(pid, batches))
		}
	}
	return profiles
}

// ProfilerActive tells an idle process from a missing profiler, as neither has samples.
func (m *Manager) ProfilerActive() bool {
	m.mu.Lock()
	now := m.now()
	m.mu.Unlock()
	return m.profiles.active(now)
}

func mergeProfiles(pid int, batches []*profileBatch) CPUProfile {
	profile := CPUProfile{PID: pid, Functions: []ProfiledFunction{}, Stacks: []ProfiledStack{}}
	merged := &profileBatch{stacks: map[string]*sampledStack{}}
	for _, batch := range batches {
		profile.PeriodNS = batch.periodNS
		if profile.Since.IsZero() || batch.since.Before(profile.Since) {
			profile.Since = batch.since
		}
		if batch.until.After(profile.Until) {
			profile.Until = batch.until
		}
		for _, stack := range batch.stacks {
			profile.Samples += stack.samples
			merged.addStack(stack.functions, stack.samples)
		}
	}

	stacks := make([]*sampledStack, 0, len(merged.stacks))
	for _, stack := range merged.stacks {
		stacks = append(stacks, stack)
	}
	slices.SortFunc(stacks, func(a, b *sampledStack) int {
		return cmp.Or(cmp.Compare(b.samples, a.samples), strings.Compare(stackKey(a.functions), stackKey(b.functions)))
	})
	indexes := map[ProfiledFunction]int{}
	for _, stack := range stacks[:min(len(stacks), maxProfileStacks)] {
		frames := make([]int, 0, len(stack.functions))
		for _, function := range stack.functions {
			index, known := indexes[function]
			if !known {
				index = len(profile.Functions)
				indexes[function] = index
				profile.Functions = append(profile.Functions, function)
			}
			frames = append(frames, index)
		}
		profile.Stacks = append(profile.Stacks, ProfiledStack{Frames: frames, Samples: stack.samples})
	}
	return profile
}

// fillCPUTime adds the CPU time to the calls whose spans the profiler can link samples to.
func fillCPUTime(calls []Call, batches []*profileBatch) {
	if len(batches) == 0 {
		return
	}
	since, until := batches[0].since, batches[0].until
	for _, batch := range batches {
		if batch.since.Before(since) {
			since = batch.since
		}
		if batch.until.After(until) {
			until = batch.until
		}
	}
	for i := range calls {
		call := &calls[i]
		started := call.EndedAt.Add(-time.Duration(call.DurationNS))
		if !call.spanID.IsValid() || started.Before(since) || call.EndedAt.After(until) {
			continue
		}
		var cpu int64
		for _, batch := range batches {
			cpu += int64(batch.spans[pcommon.SpanID(call.spanID)]) * batch.periodNS
		}
		call.CPUNS = &cpu
	}
}

func (m *Manager) receiveProfiles(w http.ResponseWriter, r *http.Request) {
	body, err := readProfileBody(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	// An export request has the wire format of profiles data. Unlike the request type, these
	// unmarshalers resolve attribute names that are references to the dictionary.
	var profiles pprofile.Profiles
	response := pprofileotlp.NewExportResponse()
	marshal := response.MarshalProto
	switch contentType {
	case "application/x-protobuf":
		profiles, err = (&pprofile.ProtoUnmarshaler{}).UnmarshalProfiles(body)
	case "application/json":
		profiles, err = (&pprofile.JSONUnmarshaler{}).UnmarshalProfiles(body)
		marshal = response.MarshalJSON
	default:
		writeError(w, http.StatusUnsupportedMediaType, fmt.Errorf("unsupported content type %q", contentType))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	m.ObserveProfiles(profiles)

	answer, err := marshal()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(answer)))
	_, _ = w.Write(answer)
}

func readProfileBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	var reader io.Reader = http.MaxBytesReader(w, r.Body, maxProfileBytes)
	switch encoding := r.Header.Get("Content-Encoding"); encoding {
	case "", "identity":
	case "gzip":
		decompressed, err := gzip.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer decompressed.Close()
		reader = decompressed
	default:
		return nil, fmt.Errorf("unsupported content encoding %q", encoding)
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxProfileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProfileBytes {
		return nil, errors.New("the profiles are too large")
	}
	return body, nil
}
