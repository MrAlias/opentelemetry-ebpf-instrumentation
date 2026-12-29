// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/collector/pdata/pprofile/pprofileotlp"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

const (
	// profileRetention is the time for which received profiles are kept.
	profileRetention = 2 * time.Minute
	// maxProfileStacks limits the distinct stacks that one process returns for each kind of sample.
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

// ProfiledStack is a call stack that was seen on the CPU, or that left it to wait.
type ProfiledStack struct {
	// Frames index the functions, from the innermost one outwards.
	Frames []int `json:"frames"`
	// Samples counts how often the stack was on the CPU.
	Samples uint64 `json:"samples"`
	// WaitNS is the time off the CPU in the waits that the profiler sampled.
	WaitNS uint64 `json:"wait_ns,omitempty"`
}

// ProcessProfile describes what a process recently ran on the CPU, and where its threads waited.
type ProcessProfile struct {
	PID int `json:"pid"`
	// PeriodNS is the CPU time that one sample stands for.
	PeriodNS  int64              `json:"period_ns"`
	Since     time.Time          `json:"since"`
	Until     time.Time          `json:"until"`
	Samples   uint64             `json:"samples"`
	WaitNS    uint64             `json:"wait_ns"`
	Functions []ProfiledFunction `json:"functions"`
	Stacks    []ProfiledStack    `json:"stacks"`
}

// sampledFrame has an address instead of a name when the profiler leaves naming to the receiver,
// as it does for C, C++, and Rust.
type sampledFrame struct {
	ProfiledFunction
	address uint64
}

type sampledStack struct {
	frames  []sampledFrame
	samples uint64
	waitNS  uint64
}

type addressResolver interface {
	ResolveLiveAddresses(app.PID, []config.DynamicCodeAddress) []string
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

// newProfileBatches reads the samples of the processes that keep selects.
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
		if len(batch.stacks) > 0 {
			batches = append(batches, batch)
		}
	}
	return batches
}

func (b *profileBatch) add(dictionary pprofile.ProfilesDictionary, profile pprofile.Profile) {
	onCPU := profile.Period() > 0 && dictionaryString(dictionary, profile.PeriodType().TypeStrindex()) == "cpu"
	waiting := dictionaryString(dictionary, profile.SampleType().TypeStrindex()) == "off_cpu"
	if !onCPU && !waiting {
		return
	}
	since := profile.Time().AsTime()
	until := since.Add(time.Duration(profile.DurationNano()))
	if b.since.IsZero() || since.Before(b.since) {
		b.since = since
	}
	if until.After(b.until) {
		b.until = until
	}
	if waiting {
		b.addWaits(dictionary, profile)
		return
	}
	b.periodNS = profile.Period()
	for _, sample := range profile.Samples().All() {
		count := uint64(max(sample.TimestampsUnixNano().Len(), 1))
		if index := int(sample.LinkIndex()); index > 0 && index < dictionary.LinkTable().Len() {
			b.spans[dictionary.LinkTable().At(index).SpanID()] += count
		}
		b.addStack(sampledStack{frames: stackFrames(dictionary, int(sample.StackIndex())), samples: count})
	}
}

func (b *profileBatch) addWaits(dictionary pprofile.ProfilesDictionary, profile pprofile.Profile) {
	for _, sample := range profile.Samples().All() {
		var wait uint64
		for _, value := range sample.Values().All() {
			wait += uint64(max(value, 0))
		}
		b.addStack(sampledStack{frames: stackFrames(dictionary, int(sample.StackIndex())), waitNS: wait})
	}
}

func (b *profileBatch) addStack(added sampledStack) {
	key := stackKey(added.frames)
	if stack := b.stacks[key]; stack != nil {
		stack.samples += added.samples
		stack.waitNS += added.waitNS
		return
	}
	if len(b.stacks) < maxProfileBatchStacks {
		b.stacks[key] = &added
	}
}

func stackKey(frames []sampledFrame) string {
	var key strings.Builder
	for _, frame := range frames {
		key.WriteString(frame.Name)
		key.WriteByte(0)
		key.WriteString(frame.File)
		key.WriteByte(0)
		key.WriteString(strconv.FormatUint(frame.address, 16))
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

// stackFrames leaves out frames that nothing is known about.
func stackFrames(dictionary pprofile.ProfilesDictionary, index int) []sampledFrame {
	frames := []sampledFrame{}
	if index < 0 || index >= dictionary.StackTable().Len() {
		return frames
	}
	for _, position := range dictionary.StackTable().At(index).LocationIndices().All() {
		if position < 0 || int(position) >= dictionary.LocationTable().Len() {
			continue
		}
		location := dictionary.LocationTable().At(int(position))
		if location.Lines().Len() == 0 {
			if file := mappingFile(dictionary, int(location.MappingIndex())); file != "" {
				frames = append(frames, sampledFrame{ProfiledFunction: ProfiledFunction{File: file}, address: location.Address()})
			}
			continue
		}
		for _, line := range location.Lines().All() {
			if line.FunctionIndex() < 0 || int(line.FunctionIndex()) >= dictionary.FunctionTable().Len() {
				continue
			}
			function := dictionary.FunctionTable().At(int(line.FunctionIndex()))
			if name := dictionaryString(dictionary, function.NameStrindex()); name != "" {
				file := dictionaryString(dictionary, function.FilenameStrindex())
				frames = append(frames, sampledFrame{ProfiledFunction: ProfiledFunction{Name: name, File: file}})
			}
		}
	}
	return frames
}

func mappingFile(dictionary pprofile.ProfilesDictionary, index int) string {
	if index <= 0 || index >= dictionary.MappingTable().Len() {
		return ""
	}
	name := dictionaryString(dictionary, dictionary.MappingTable().At(index).FilenameStrindex())
	if name == "" {
		return ""
	}
	return path.Base(name)
}

// nameFrames returns the stacks with the names of the functions at their addresses. Frames
// that stay unnamed are left out.
func nameFrames(pid int, resolver addressResolver, stacks map[string]*sampledStack) []sampledStack {
	positions := map[config.DynamicCodeAddress]int{}
	var addresses []config.DynamicCodeAddress
	for _, stack := range stacks {
		for _, frame := range stack.frames {
			address := config.DynamicCodeAddress{File: frame.File, Address: frame.address}
			if _, known := positions[address]; frame.Name == "" && !known {
				positions[address] = len(addresses)
				addresses = append(addresses, address)
			}
		}
	}
	names := make([]string, len(addresses))
	if resolver != nil && len(addresses) > 0 {
		names = resolver.ResolveLiveAddresses(app.PID(pid), addresses)
	}

	named := make([]sampledStack, 0, len(stacks))
	for _, stack := range stacks {
		frames := make([]sampledFrame, 0, len(stack.frames))
		for _, frame := range stack.frames {
			if frame.Name == "" {
				frame.Name = names[positions[config.DynamicCodeAddress{File: frame.File, Address: frame.address}]]
				frame.address = 0
			}
			if frame.Name != "" {
				frames = append(frames, frame)
			}
		}
		named = append(named, sampledStack{frames: frames, samples: stack.samples, waitNS: stack.waitNS})
	}
	return named
}

// ObserveProfiles keeps the samples of the processes that OBI observes.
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

// ListProfiles returns what the selected processes recently ran on the CPU, and where they waited.
func (m *Manager) ListProfiles(criteria services.GlobDefinitionCriteria) []ProcessProfile {
	m.mu.Lock()
	resolvers := map[int]addressResolver{}
	for pid, bound := range m.targets {
		if len(criteria) == 0 || (m.matches[pid] != nil && m.matches[pid](criteria)) {
			resolver, ok := bound.tracer.(addressResolver)
			if !ok {
				resolver, _ = m.symbols.(addressResolver)
			}
			resolvers[pid] = resolver
		}
	}
	now := m.now()
	m.mu.Unlock()

	profiles := []ProcessProfile{}
	for _, pid := range slices.Sorted(maps.Keys(resolvers)) {
		if batches := m.profiles.of(pid, now); len(batches) > 0 {
			profiles = append(profiles, mergeProfiles(pid, resolvers[pid], batches))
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

func mergeProfiles(pid int, resolver addressResolver, batches []*profileBatch) ProcessProfile {
	profile := ProcessProfile{PID: pid, Functions: []ProfiledFunction{}, Stacks: []ProfiledStack{}}
	merged := &profileBatch{stacks: map[string]*sampledStack{}}
	for _, batch := range batches {
		profile.PeriodNS = max(profile.PeriodNS, batch.periodNS)
		if profile.Since.IsZero() || batch.since.Before(profile.Since) {
			profile.Since = batch.since
		}
		if batch.until.After(profile.Until) {
			profile.Until = batch.until
		}
		for _, stack := range batch.stacks {
			profile.Samples += stack.samples
			profile.WaitNS += stack.waitNS
			merged.addStack(*stack)
		}
	}
	// Several addresses can be in the same function.
	named := &profileBatch{stacks: map[string]*sampledStack{}}
	for _, stack := range nameFrames(pid, resolver, merged.stacks) {
		named.addStack(stack)
	}

	indexes := map[ProfiledFunction]int{}
	for _, stack := range mostFrequentStacks(named.stacks) {
		frames := make([]int, 0, len(stack.frames))
		for _, frame := range stack.frames {
			index, known := indexes[frame.ProfiledFunction]
			if !known {
				index = len(profile.Functions)
				indexes[frame.ProfiledFunction] = index
				profile.Functions = append(profile.Functions, frame.ProfiledFunction)
			}
			frames = append(frames, index)
		}
		profile.Stacks = append(profile.Stacks, ProfiledStack{Frames: frames, Samples: stack.samples, WaitNS: stack.waitNS})
	}
	return profile
}

// mostFrequentStacks limits the stacks on the CPU and the waiting ones separately, because
// their numbers cannot be compared.
func mostFrequentStacks(stacks map[string]*sampledStack) []*sampledStack {
	sorted := func(value func(*sampledStack) uint64) []*sampledStack {
		selected := slices.DeleteFunc(slices.Collect(maps.Values(stacks)), func(stack *sampledStack) bool { return value(stack) == 0 })
		slices.SortFunc(selected, func(a, b *sampledStack) int {
			return cmp.Or(cmp.Compare(value(b), value(a)), strings.Compare(stackKey(a.frames), stackKey(b.frames)))
		})
		return selected[:min(len(selected), maxProfileStacks)]
	}
	result := sorted(func(stack *sampledStack) uint64 { return stack.samples })
	included := make(map[*sampledStack]bool, len(result))
	for _, stack := range result {
		included[stack] = true
	}
	for _, stack := range sorted(func(stack *sampledStack) uint64 { return stack.waitNS }) {
		if !included[stack] {
			result = append(result, stack)
		}
	}
	return result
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
