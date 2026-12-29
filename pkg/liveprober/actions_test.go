// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

type fakeAction struct{ closed bool }

func (a *fakeAction) Close() error { a.closed = true; return nil }

func (*fakeAction) Counts() (calls, matched uint64, err error) { return 5, 2, nil }

type actionTracer struct {
	resolvingTracer
	attached []*fakeAction
	open     int
	err      error
}

func (a *actionTracer) AttachLiveAction(app.PID, *config.DynamicActionSpec, time.Time) (io.Closer, error) {
	if a.err != nil {
		return nil, a.err
	}
	for _, action := range a.attached {
		if !action.closed {
			a.open++
		}
	}
	action := &fakeAction{}
	a.attached = append(a.attached, action)
	return action, nil
}

func actionManager(t *testing.T) (*Manager, *actionTracer, *time.Time) {
	t.Helper()
	m := New()
	m.allowActions = true
	now := time.Now()
	m.now = func() time.Time { return now }
	tracer := &actionTracer{}
	m.identity = func(int) (processIdentity, error) { return processIdentity{startTime: 42}, nil }
	m.ObserveProcess(123, func(services.GlobDefinitionCriteria) bool { return true })
	require.NoError(t, m.RegisterTarget(123, 1, tracer, nil))
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	return m, tracer, &now
}

const actionRule = `{"service":[{"target_pids":[123]}],"actions":[{"name":"no-coupons","function":"main.applyCoupon",
	"when":[{"arg":"arg0","value":"FROG20"}],"set_args":{"arg0":""},"ttl":"10m"}]}`

func putRule(m *Manager, id, body string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/v1/dynamic-instrumentation/rules/"+id, strings.NewReader(body)))
	return response
}

func TestActionLifecycle(t *testing.T) {
	m, tracer, now := actionManager(t)
	response := putRule(m, "mitigate", actionRule)
	require.Equal(t, http.StatusOK, response.Code, response.Body)
	var applied struct {
		Probes  []ProbeResult  `json:"probes"`
		Actions []ActionResult `json:"actions"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &applied))
	require.NotNil(t, applied.Probes)
	require.Len(t, applied.Actions, 1)
	require.Equal(t, "attached", applied.Actions[0].Status)
	require.Equal(t, uint64(2), applied.Actions[0].Matched)
	require.True(t, applied.Actions[0].ExpiresAt.Equal(now.Add(10*time.Minute)))

	list := httptest.NewRecorder()
	m.Handler().ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/v1/dynamic-instrumentation/rules", nil))
	require.Contains(t, list.Body.String(), `"set_args":{"arg0":""}`)

	*now = now.Add(5 * time.Minute)
	require.Equal(t, http.StatusOK, putRule(m, "mitigate", actionRule).Code)
	require.Len(t, tracer.attached, 2, "applying a rule again renews its deadline")
	require.Zero(t, tracer.open, "an action must be detached before its replacement is attached")

	*now = now.Add(9 * time.Minute)
	m.RefreshMatches()
	require.Len(t, m.ListActions(nil), 1)
	*now = now.Add(time.Minute)
	m.RefreshMatches()
	require.Empty(t, m.ListActions(nil))
	require.True(t, tracer.attached[1].closed)
	require.Equal(t, "expired", m.ruleActions("mitigate")[0].Status)
}

func TestActionRemovedWithRuleAndProcess(t *testing.T) {
	m, tracer, _ := actionManager(t)
	require.Equal(t, http.StatusOK, putRule(m, "mitigate", actionRule).Code)
	require.NoError(t, m.DeleteRule("mitigate"))
	require.True(t, tracer.attached[0].closed)

	require.Equal(t, http.StatusOK, putRule(m, "mitigate", actionRule).Code)
	m.UnregisterTarget(123)
	require.True(t, tracer.attached[1].closed)
}

func TestActionExpiresNoLaterThanItsRule(t *testing.T) {
	m, tracer, now := actionManager(t)
	rule, err := RuleJSON([]byte(actionRule))
	require.NoError(t, err)
	_, err = m.ApplyRuleWithTTL("mitigate", rule, time.Minute)
	require.NoError(t, err)
	require.True(t, m.ListActions(nil)[0].ExpiresAt.Equal(m.ruleExpiry("mitigate")))

	_, err = m.ApplyRuleWithTTL("mitigate", rule, time.Hour)
	require.NoError(t, err)
	require.True(t, m.ListActions(nil)[0].ExpiresAt.Equal(now.Add(10*time.Minute)))

	m.expireRule("api/mitigate", m.rules["api/mitigate"].lease)
	require.Empty(t, m.ListActions(nil))
	require.True(t, tracer.attached[1].closed)
}

func TestActionConflictKeepsAttachedRule(t *testing.T) {
	for _, ids := range [][2]string{{"a", "b"}, {"b", "a"}} {
		holder, other := ids[0], ids[1]
		t.Run(holder+" is attached", func(t *testing.T) {
			m, tracer, now := actionManager(t)
			require.Equal(t, http.StatusOK, putRule(m, holder, actionRule).Code)
			response := putRule(m, other, strings.Replace(actionRule, `"10m"`, `"30m"`, 1))
			require.Equal(t, http.StatusMultiStatus, response.Code)
			require.Contains(t, response.Body.String(), "already has an action")
			require.Len(t, tracer.attached, 1)
			require.False(t, tracer.attached[0].closed)
			require.Equal(t, "api/"+holder, m.ListActions(nil)[0].Rule)

			*now = now.Add(11 * time.Minute)
			m.RefreshMatches()
			require.True(t, tracer.attached[0].closed)
			require.Equal(t, "api/"+other, m.ListActions(nil)[0].Rule)
		})
	}
}

func TestActionMovesToOtherRuleWhenReleased(t *testing.T) {
	m, _, _ := actionManager(t)
	require.Equal(t, http.StatusOK, putRule(m, "b", actionRule).Code)
	require.Equal(t, http.StatusMultiStatus, putRule(m, "a", actionRule).Code)
	require.Equal(t, http.StatusOK, putRule(m, "b", strings.Replace(actionRule, "main.applyCoupon", "main.total", 1)).Code)

	attached := m.ListActions(nil)
	require.Len(t, attached, 2)
	require.Equal(t, "api/a", attached[0].Rule)
	require.Equal(t, "api/b", attached[1].Rule)
}

func TestActionErrors(t *testing.T) {
	m, tracer, _ := actionManager(t)
	tracer.err = errors.New("kernel refused")
	response := putRule(m, "a", actionRule)
	require.Equal(t, http.StatusMultiStatus, response.Code)
	require.Contains(t, response.Body.String(), "kernel refused")

	m.allowActions = false
	response = putRule(m, "a", actionRule)
	require.Equal(t, http.StatusForbidden, response.Code)

	m.allowActions = true
	response = putRule(m, "a", strings.Replace(actionRule, "main.applyCoupon", "runtime.mallocgc", 1))
	require.Equal(t, http.StatusUnprocessableEntity, response.Code)
	require.Contains(t, response.Body.String(), "protected package")
}

func TestActionUnsupportedTarget(t *testing.T) {
	m, _ := dynamicManager(t)
	m.allowActions = true
	response := putRule(m, "a", actionRule)
	require.Equal(t, http.StatusMultiStatus, response.Code)
	require.Contains(t, response.Body.String(), "not supported for this process")
}

func TestActionConfigReloadKeepsDeadline(t *testing.T) {
	m, tracer, now := actionManager(t)
	rule, err := RuleJSON([]byte(actionRule))
	require.NoError(t, err)
	require.NoError(t, m.SetConfigRules([]config.DynamicInstrumentationRule{rule}))
	*now = now.Add(time.Minute)
	require.NoError(t, m.SetConfigRules([]config.DynamicInstrumentationRule{rule, ruleFor(t, "main.one")}))
	require.Len(t, tracer.attached, 1)
	require.False(t, tracer.attached[0].closed)
}
