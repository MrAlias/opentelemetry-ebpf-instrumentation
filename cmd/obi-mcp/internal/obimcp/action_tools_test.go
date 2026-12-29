// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp

import (
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/liveprober"
)

// actionTracer records the attached action and reports the counters that a test sets.
type actionTracer struct {
	fakeTracer
	attached       *config.DynamicActionSpec
	expires        time.Time
	calls, matched uint64
	liveError      error
	canFail        bool
}

type actionLink struct{ tracer *actionTracer }

func (l actionLink) Close() error {
	l.tracer.attached = nil
	return nil
}

func (l actionLink) Counts() (uint64, uint64, error) { return l.tracer.calls, l.tracer.matched, nil }

func (t *actionTracer) AttachLiveAction(_ app.PID, action *config.DynamicActionSpec, expires time.Time) (io.Closer, error) {
	if !action.DryRun && t.liveError != nil {
		return nil, t.liveError
	}
	t.attached, t.expires = action, expires
	return actionLink{t}, nil
}

func (t *actionTracer) ResolveLiveSignature(_ app.PID, function string) (config.DynamicFunctionSignature, error) {
	if function != "main.applyCoupon" {
		return config.DynamicFunctionSignature{}, errors.New("not found")
	}
	liveError := ""
	if t.liveError != nil {
		liveError = t.liveError.Error()
	}
	return config.DynamicFunctionSignature{
		CanFail: t.canFail, LiveError: liveError, Source: "main.go:7", Args: []config.DynamicFunctionValue{{Name: "arg0", Parameter: "code", Type: "string", Kind: config.DynamicValueString}},
		Results: []config.DynamicFunctionValue{{Name: "return0", Type: "int", Kind: config.DynamicValueInt}},
	}, nil
}

func startActionOBI(t *testing.T, allowed bool) (*actionTracer, *liveprober.Manager, *httptest.Server) {
	t.Helper()
	manager, server := startOBI(t)
	cfg := config.DefaultDynamicInstrumentationConfig()
	cfg.AllowActions = allowed
	manager.Configure(cfg, fakeTracer{}, nil)
	tracer := &actionTracer{}
	require.NoError(t, manager.RegisterTarget(os.Getpid(), 1, tracer, nil))
	return tracer, manager, server
}

func bypassCoupon() map[string]any {
	return map[string]any{
		"service": selfSelector(), "function": "main.applyCoupon", "name": "bypass-coupon",
		"when": []map[string]any{{"arg": "arg0", "value": "FROG20"}},
		"skip": map[string]any{"returns": []string{"arg1"}},
	}
}

func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	listed, err := session.ListTools(t.Context(), nil)
	require.NoError(t, err)
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestActionLifecycle(t *testing.T) {
	tracer, _, obi := startActionOBI(t, true)
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})

	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	require.True(t, tracer.attached.DryRun)
	require.Empty(t, preview.CannotGoLive)
	require.Equal(t, "attached", preview.Rules[0].ActionResults[0].Status)

	apply := map[string]any{"rule_id": preview.RuleID, "ttl_minutes": 120}
	tracer.calls = 7
	refused := callTool(t, session, "apply_action", apply)
	require.True(t, refused.IsError)
	require.Contains(t, resultText(refused), "none of the 7 calls")
	require.True(t, tracer.attached.DryRun)

	tracer.matched = 3
	listed := callToolOK[listInstrumentationOutput](t, session, "list_instrumentation", nil)
	require.Equal(t, uint64(3), listed.Rules[0].ActionResults[0].Matched)

	previewed := *tracer.attached
	live := callToolOK[actionOutput](t, session, "apply_action", apply)
	require.Equal(t, preview.RuleID, live.RuleID)
	require.False(t, live.Rules[0].Actions[0].DryRun)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), tracer.expires, time.Minute)
	previewed.DryRun, previewed.TTL = false, tracer.attached.TTL
	require.Equal(t, previewed, *tracer.attached, "only what was previewed may go live")

	tracer.matched = 0
	callToolOK[actionOutput](t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
	require.WithinDuration(t, time.Now().Add(defaultActionMinutes*time.Minute), tracer.expires, time.Minute)

	callToolOK[removeInstrumentationOutput](t, session, "remove_instrumentation", map[string]any{"rule_id": preview.RuleID})
	require.Nil(t, tracer.attached)
}

func TestPreviewReplacesEarlierPreview(t *testing.T) {
	tracer, manager, obi := startActionOBI(t, true)
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	require.Empty(t, preview.ActiveSince)

	narrower := bypassCoupon()
	narrower["when"] = []map[string]any{{"arg": "arg0", "value": "FROG20"}, {"arg": "arg1", "value": "10261"}}
	var refused *mcp.CallToolResult
	for range 8 { // OBI itself decides by the order of the random IDs.
		refused = callTool(t, session, "preview_action", narrower)
		require.True(t, refused.IsError)
		require.Contains(t, resultText(refused), preview.RuleID+" already previews an action")
	}
	require.Len(t, tracer.attached.When, 1)

	narrower["rule_id"] = preview.RuleID
	replaced := callToolOK[actionOutput](t, session, "preview_action", narrower)
	require.Equal(t, preview.RuleID, replaced.RuleID)
	require.Len(t, manager.ListActions(nil), 1)
	require.Len(t, tracer.attached.When, 2)
	require.True(t, tracer.attached.DryRun)

	apply := map[string]any{"rule_id": preview.RuleID}
	require.True(t, callTool(t, session, "apply_action", apply).IsError, "the new preview has not matched a call")
	tracer.matched = 1
	require.NotEmpty(t, callToolOK[actionOutput](t, session, "apply_action", apply).ActiveSince)

	for _, ruleID := range []string{preview.RuleID, ""} {
		narrower["rule_id"] = ruleID
		refused = callTool(t, session, "preview_action", narrower)
		require.True(t, refused.IsError)
		require.Contains(t, resultText(refused), "is live")
	}
	require.False(t, tracer.attached.DryRun)

	narrower["rule_id"] = "somebody-elses-rule"
	require.True(t, callTool(t, session, "preview_action", narrower).IsError)
}

// brokenTracer lists functions that spans cannot attach to.
type brokenTracer struct{ fakeTracer }

func (brokenTracer) AttachLiveSpan(app.PID, uint32, *config.CustomSpanSpec, uint64, string, uint64) (io.Closer, error) {
	return nil, errors.New("inlined function")
}

func TestInstrumentRemovesRuleWhenNothingAttaches(t *testing.T) {
	manager, obi := startOBI(t)
	require.NoError(t, manager.RegisterTarget(os.Getpid(), 1, brokenTracer{}, nil))
	session := connect(t, Config{OBIURLs: []string{obi.URL}})

	result := callTool(t, session, "instrument", map[string]any{
		"service": selfSelector(), "functions": []string{"main.applyCoupon"}, "name": "slow",
	})
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "inlined function")
	require.Empty(t, callToolOK[listInstrumentationOutput](t, session, "list_instrumentation", nil).Rules)
}

func TestDescribeFunction(t *testing.T) {
	_, _, obi := startActionOBI(t, false)
	session := connect(t, Config{OBIURLs: []string{obi.URL}})
	request := func(function string) map[string]any {
		return map[string]any{"service": selfSelector(), "function": function}
	}
	described := callToolOK[describeFunctionOutput](t, session, "describe_function", request("main.applyCoupon"))
	require.Len(t, described.Processes, 1)
	require.Equal(t, "code", described.Processes[0].Signature.Args[0].Parameter)
	require.Len(t, described.Processes[0].Signature.Results, 1)

	described = callToolOK[describeFunctionOutput](t, session, "describe_function", request("main.missing"))
	require.Equal(t, "not found", described.Processes[0].Error)
	require.True(t, callTool(t, session, "describe_function", request("")).IsError)
}

func TestPreviewWarnsWhenItCannotGoLive(t *testing.T) {
	tracer, _, obi := startActionOBI(t, true)
	tracer.liveError = errors.New("old kernel")
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	require.Len(t, preview.CannotGoLive, 1)
	require.Equal(t, "old kernel", preview.CannotGoLive[0].Error)
}

func TestActionThatFails(t *testing.T) {
	tracer, _, obi := startActionOBI(t, true)
	tracer.canFail, tracer.matched = true, 1
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	described := callToolOK[describeFunctionOutput](t, session, "describe_function", map[string]any{"service": selfSelector(), "function": "main.applyCoupon"})
	require.True(t, described.Processes[0].Signature.CanFail)

	request := bypassCoupon()
	request["skip"] = map[string]any{"error": "coupons are unavailable"}
	preview := callToolOK[actionOutput](t, session, "preview_action", request)
	callToolOK[actionOutput](t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
	require.False(t, tracer.attached.DryRun)
	require.Equal(t, "coupons are unavailable", tracer.attached.Skip.Error)
	require.Empty(t, tracer.attached.Skip.Returns)

	request["skip"] = map[string]any{"error": "x", "returns": []string{"arg1"}}
	require.True(t, callTool(t, session, "preview_action", request).IsError)
}

func TestApplyActionLeavesNothingBehindOnFailure(t *testing.T) {
	tracer, manager, obi := startActionOBI(t, true)
	tracer.matched, tracer.liveError = 1, errors.New("needs Linux 6.18 or newer")
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})

	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	result := callTool(t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "needs Linux 6.18")
	require.Empty(t, manager.ListActions(nil))
	require.Empty(t, callToolOK[listInstrumentationOutput](t, session, "list_instrumentation", nil).Rules)
}

func TestActionsNeedOptIn(t *testing.T) {
	_, _, obi := startActionOBI(t, false)
	require.NotContains(t, toolNames(t, connect(t, Config{OBIURLs: []string{obi.URL}})), "preview_action")

	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	require.Contains(t, toolNames(t, session), "apply_action")
	result := callTool(t, session, "preview_action", bypassCoupon())
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "allow_actions")
}

func TestActionsRejectUnsafeRequests(t *testing.T) {
	tracer, manager, obi := startActionOBI(t, true)
	tracer.matched = 1
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	for name, overrides := range map[string]map[string]any{
		"glob":          {"function": "main.*"},
		"no effect":     {"skip": nil},
		"two effects":   {"set_args": map[string]string{"arg0": "1"}},
		"long preview":  {"ttl_minutes": maxTTLMinutes + 1},
		"invalid name":  {"name": "Bypass coupon"},
		"wrong process": {"service": map[string]any{"target_pids": []int{1}}},
		"bad operator":  {"when": []map[string]any{{"arg": "arg0", "op": "like", "value": "x"}}},
	} {
		request := bypassCoupon()
		for key, value := range overrides {
			if value == nil {
				delete(request, key)
				continue
			}
			request[key] = value
		}
		require.True(t, callTool(t, session, "preview_action", request).IsError, name)
	}
	require.Empty(t, manager.ListActions(nil))

	for _, request := range []map[string]any{
		{"rule_id": "somebody-elses-rule"},
		{"rule_id": rulePrefix + "missing"},
		{"rule_id": rulePrefix + "missing", "ttl_minutes": maxActionMinutes + 1},
	} {
		require.True(t, callTool(t, session, "apply_action", request).IsError, request)
	}
}
