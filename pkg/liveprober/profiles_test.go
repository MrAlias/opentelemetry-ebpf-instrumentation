// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/trace"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
)

const testPeriod = 10 * time.Millisecond

type testSample struct {
	stack   []string
	samples int
	span    trace.SpanID
}

func testProfiles(pid int64, since time.Time, samples ...testSample) pprofile.Profiles {
	profiles := pprofile.NewProfiles()
	dictionary := profiles.Dictionary()
	text := func(value string) int32 {
		dictionary.StringTable().Append(value)
		return int32(dictionary.StringTable().Len() - 1)
	}
	text("")
	dictionary.LinkTable().AppendEmpty()
	dictionary.StackTable().AppendEmpty()

	resource := profiles.ResourceProfiles().AppendEmpty()
	resource.Resource().Attributes().PutInt("process.pid", pid)
	list := resource.ScopeProfiles().AppendEmpty().Profiles()
	// Time off the CPU comes as a profile without a period.
	list.AppendEmpty().Samples().AppendEmpty()
	profile := list.AppendEmpty()
	profile.SetPeriod(testPeriod.Nanoseconds())
	profile.PeriodType().SetTypeStrindex(text("cpu"))
	profile.SetTime(pcommon.NewTimestampFromTime(since))
	profile.SetDurationNano(uint64(5 * time.Second))
	for _, item := range samples {
		sample := profile.Samples().AppendEmpty()
		for range item.samples {
			sample.TimestampsUnixNano().Append(uint64(since.UnixNano()))
		}
		stack := dictionary.StackTable().AppendEmpty()
		for _, name := range item.stack {
			function := dictionary.FunctionTable().AppendEmpty()
			function.SetNameStrindex(text(name))
			location := dictionary.LocationTable().AppendEmpty()
			location.Lines().AppendEmpty().SetFunctionIndex(int32(dictionary.FunctionTable().Len() - 1))
			stack.LocationIndices().Append(int32(dictionary.LocationTable().Len() - 1))
		}
		sample.SetStackIndex(int32(dictionary.StackTable().Len() - 1))
		if item.span.IsValid() {
			link := dictionary.LinkTable().AppendEmpty()
			link.SetSpanID(pcommon.SpanID(item.span))
			sample.SetLinkIndex(int32(dictionary.LinkTable().Len() - 1))
		}
	}
	return profiles
}

func postProfiles(t *testing.T, m *Manager, profiles pprofile.Profiles) {
	t.Helper()
	data, err := (&pprofile.ProtoMarshaler{}).MarshalProfiles(profiles)
	require.NoError(t, err)
	var body bytes.Buffer
	compressed := gzip.NewWriter(&body)
	_, err = compressed.Write(data)
	require.NoError(t, err)
	require.NoError(t, compressed.Close())

	request := httptest.NewRequest(http.MethodPost, profilesPath, &body)
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("Content-Encoding", "gzip")
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
}

func TestProfilesOverHTTP(t *testing.T) {
	m, _ := dynamicManager(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	postProfiles(t, m, testProfiles(123, now,
		testSample{stack: []string{"main.burn", "main.handle"}, samples: 2},
		testSample{stack: []string{"runtime.schedule"}, samples: 3}))
	postProfiles(t, m, testProfiles(123, now.Add(5*time.Second), testSample{stack: []string{"main.burn", "main.handle"}, samples: 4}))
	postProfiles(t, m, testProfiles(999, now, testSample{stack: []string{"other"}, samples: 1}))

	var got struct {
		Processes      []ProcessProfile `json:"processes"`
		ProfilerActive bool             `json:"profiler_active"`
	}
	getJSON(t, m, "/profile", &got)
	require.Len(t, got.Processes, 1, "OBI does not observe the other process")
	profile := got.Processes[0]
	require.Equal(t, uint64(9), profile.Samples)
	require.Equal(t, testPeriod.Nanoseconds(), profile.PeriodNS)
	require.Equal(t, 10*time.Second, profile.Until.Sub(profile.Since))
	require.Equal(t, []ProfiledFunction{{Name: "main.burn"}, {Name: "main.handle"}, {Name: "runtime.schedule"}}, profile.Functions)
	require.Equal(t, []ProfiledStack{{Frames: []int{0, 1}, Samples: 6}, {Frames: []int{2}, Samples: 3}}, profile.Stacks)

	now = now.Add(profileRetention + time.Second)
	getJSON(t, m, "/profile", &got)
	require.Empty(t, got.Processes)
	require.False(t, got.ProfilerActive)

	postProfiles(t, m, testProfiles(999, now, testSample{stack: []string{"other"}, samples: 1}))
	getJSON(t, m, "/profile", &got)
	require.Empty(t, got.Processes)
	require.True(t, got.ProfilerActive, "the profiler runs, but the observed process is idle")
}

func TestCallsReportCPUTime(t *testing.T) {
	m, tracer := dynamicManager(t)
	require.NoError(t, m.RegisterTarget(123, 1, tracer, func() svc.Attrs { return svc.Attrs{SDKLanguage: svc.InstrumentableGolang} }))
	_, err := m.ApplyRule("rule", ruleFor(t, "main.one"))
	require.NoError(t, err)
	cookie := m.dynamic[dynamicKey{pid: 123, function: "main.one"}].cookie
	call := observedCall(time.Second)
	call.SpanID = trace.SpanID{1}
	m.ObserveCall(cookie, call)
	ended := m.ListCalls(nil, "main.one")[0].Recent[0].EndedAt

	require.Nil(t, m.ListCalls(nil, "main.one")[0].Recent[0].CPUNS, "no profiler sends samples")
	m.ObserveProfiles(testProfiles(123, ended.Add(-3*time.Second),
		testSample{stack: []string{"main.one"}, samples: 7, span: call.SpanID},
		testSample{stack: []string{"main.one"}, samples: 5, span: trace.SpanID{2}}))
	cpu := m.ListCalls(nil, "main.one")[0].Recent[0].CPUNS
	require.NotNil(t, cpu)
	require.Equal(t, 7*testPeriod.Nanoseconds(), *cpu)
}

func TestReceiveProfilesRejectsOtherContent(t *testing.T) {
	m, _ := dynamicManager(t)
	for contentType, status := range map[string]int{"text/plain": http.StatusUnsupportedMediaType, "application/x-protobuf": http.StatusBadRequest} {
		request := httptest.NewRequest(http.MethodPost, profilesPath, bytes.NewReader([]byte("no profile")))
		request.Header.Set("Content-Type", contentType)
		response := httptest.NewRecorder()
		m.Handler().ServeHTTP(response, request)
		require.Equal(t, status, response.Code)
	}
}

type testAddressResolver struct{ got []config.DynamicCodeAddress }

func (r *testAddressResolver) ResolveLiveAddresses(_ app.PID, addresses []config.DynamicCodeAddress) []string {
	r.got = append(r.got, addresses...)
	names := make([]string, len(addresses))
	for i, address := range addresses {
		if address.File == "fraud" {
			names[i] = "risk_score"
		}
	}
	return names
}

func TestNativeWaitsGetNames(t *testing.T) {
	profiles := pprofile.NewProfiles()
	dictionary := profiles.Dictionary()
	dictionary.StringTable().Append("", "off_cpu", "/app/fraud", "unknown.so")
	dictionary.MappingTable().AppendEmpty()
	dictionary.MappingTable().AppendEmpty().SetFilenameStrindex(2)
	dictionary.MappingTable().AppendEmpty().SetFilenameStrindex(3)
	profile := profiles.ResourceProfiles().AppendEmpty().ScopeProfiles().AppendEmpty().Profiles().AppendEmpty()
	profiles.ResourceProfiles().At(0).Resource().Attributes().PutInt("process.pid", 1)
	profile.SampleType().SetTypeStrindex(1)
	// Two places in the same function, called from a file without names.
	for i, address := range []uint64{0x1a40, 0x1a50} {
		stack := dictionary.StackTable().AppendEmpty()
		for mapping, at := range []uint64{address, 0x10} {
			location := dictionary.LocationTable().AppendEmpty()
			location.SetMappingIndex(int32(mapping + 1))
			location.SetAddress(at)
			stack.LocationIndices().Append(int32(dictionary.LocationTable().Len() - 1))
		}
		sample := profile.Samples().AppendEmpty()
		sample.SetStackIndex(int32(i))
		sample.Values().Append(100)
	}

	batches := newProfileBatches(profiles, time.Now(), func(int) bool { return true })
	require.Len(t, batches, 1)
	resolver := &testAddressResolver{}
	merged := mergeProfiles(1, resolver, batches)
	require.Len(t, resolver.got, 3, "each address is looked up once")
	require.Equal(t, uint64(200), merged.WaitNS)
	require.Zero(t, merged.Samples)
	require.Equal(t, []ProfiledFunction{{Name: "risk_score", File: "fraud"}}, merged.Functions)
	require.Equal(t, []ProfiledStack{{Frames: []int{0}, WaitNS: 200}}, merged.Stacks)
	require.Empty(t, mergeProfiles(1, nil, batches).Functions)
}
