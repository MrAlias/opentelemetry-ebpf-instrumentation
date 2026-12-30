// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
)

type answerForm func(form *mcp.ElicitParams) *mcp.ElicitResult

func choose(decision string) *mcp.ElicitResult {
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{approvalField: decision}}
}

func formChoices(form *mcp.ElicitParams) []any {
	field := form.RequestedSchema.(map[string]any)["properties"].(map[string]any)[approvalField]
	return field.(map[string]any)["enum"].([]any)
}

func approve(form *mcp.ElicitParams) *mcp.ElicitResult {
	return choose(formChoices(form)[1].(string))
}

func connectPerson(t *testing.T, obiURL, protocol string, answer answerForm) *mcp.ClientSession {
	t.Helper()
	server, err := NewServer(Config{OBIURLs: []string{obiURL}, AllowActions: true})
	require.NoError(t, err)
	return connectClient(t, server, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, request *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return answer(request.Params), nil
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
}

func connectApproving(t *testing.T, obiURL string) *mcp.ClientSession {
	t.Helper()
	return connectPerson(t, obiURL, "", approve)
}

func TestApplyActionAsksThePerson(t *testing.T) {
	for _, protocol := range []string{"2025-06-18", "2026-07-28"} {
		t.Run(protocol, func(t *testing.T) {
			tracer, _, obi := startActionOBI(t, true)
			tracer.calls, tracer.matched = 7, 3
			var forms []*mcp.ElicitParams
			session := connectPerson(t, obi.URL, protocol, func(form *mcp.ElicitParams) *mcp.ElicitResult {
				require.True(t, tracer.attached.DryRun || len(forms) == 1, "nothing may change before the answer")
				forms = append(forms, form)
				return approve(form)
			})
			preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
			require.Empty(t, forms)
			require.NotContains(t, preview.NextStep, "web interface")

			apply := map[string]any{"rule_id": preview.RuleID, "ttl_minutes": 20}
			live := callToolOK[actionOutput](t, session, "apply_action", apply)
			require.False(t, live.Rules[0].Actions[0].DryRun)
			require.False(t, tracer.attached.DryRun)
			require.Len(t, forms, 1)
			require.Contains(t, strings.ReplaceAll(forms[0].Message, "\n", " "), `when code (arg0) equals "FROG20", main.applyCoupon does not run and returns the value of`)
			require.Equal(t, []any{approvalKeep, "Make this change live for 20 minutes"}, formChoices(forms[0]))

			callToolOK[actionOutput](t, session, "apply_action", apply)
			require.Len(t, forms, 2)
			require.Equal(t, "Keep this change live for 20 more minutes", formChoices(forms[1])[1])
		})
	}
}

func TestOnlyTheExplicitChoiceApproves(t *testing.T) {
	for name, answer := range map[string]*mcp.ElicitResult{
		"keep":         choose(approvalKeep),
		"decline":      {Action: "decline"},
		"cancel":       {Action: "cancel"},
		"empty accept": {Action: "accept"},
	} {
		for _, protocol := range []string{"2025-06-18", "2026-07-28"} {
			t.Run(name+" "+protocol, func(t *testing.T) {
				tracer, _, obi := startActionOBI(t, true)
				tracer.matched = 1
				session := connectPerson(t, obi.URL, protocol, func(*mcp.ElicitParams) *mcp.ElicitResult { return answer })
				preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())

				result := callTool(t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
				require.True(t, result.IsError)
				require.Contains(t, strings.ToLower(resultText(result)), "nothing was changed")
				require.True(t, tracer.attached.DryRun)
			})
		}
	}
}

func TestApplyActionNeedsAClientThatCanAsk(t *testing.T) {
	tracer, _, obi := startActionOBI(t, true)
	tracer.matched = 1
	session := connect(t, Config{OBIURLs: []string{obi.URL}, AllowActions: true})
	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	require.Contains(t, preview.NextStep, "web interface")

	result := callTool(t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
	require.True(t, result.IsError)
	require.Contains(t, resultText(result), "cannot ask a person")
	require.True(t, tracer.attached.DryRun)
	callToolOK[removeInstrumentationOutput](t, session, "remove_instrumentation", map[string]any{"rule_id": preview.RuleID})
}

func TestAnswerAppliesOnlyWhatWasShown(t *testing.T) {
	tracer, _, obi := startActionOBI(t, true)
	tracer.matched = 1
	var session *mcp.ClientSession
	broader := bypassCoupon()
	delete(broader, "when")
	session = connectPerson(t, obi.URL, "", func(form *mcp.ElicitParams) *mcp.ElicitResult {
		callToolOK[actionOutput](t, session, "preview_action", broader)
		return approve(form)
	})
	preview := callToolOK[actionOutput](t, session, "preview_action", bypassCoupon())
	broader["rule_id"] = preview.RuleID
	callToolOK[actionOutput](t, session, "apply_action", map[string]any{"rule_id": preview.RuleID})
	require.False(t, tracer.attached.DryRun)
	require.Len(t, tracer.attached.When, 1)
}

func TestApprovalsWorkOnceAndExpire(t *testing.T) {
	var waiting approvals
	key := waiting.add(pendingAction{ruleID: "a"})
	_, ok := waiting.take("guess")
	require.False(t, ok)
	action, ok := waiting.take(key)
	require.True(t, ok)
	require.Equal(t, "a", action.ruleID)
	_, ok = waiting.take(key)
	require.False(t, ok)

	key = waiting.add(pendingAction{})
	late := waiting.pending[key]
	late.deadline = time.Now().Add(-time.Second)
	waiting.pending[key] = late
	_, ok = waiting.take(key)
	require.False(t, ok)
}

func TestDescribeAction(t *testing.T) {
	parameters := map[string]string{"arg0": "code", "arg1": "sub\ntotal"}
	for want, action := range map[string]*Action{
		"for every call, f does not run": {Skip: &ActionSkip{}},
		`when code (arg0) not equals "x\n", f does not run and fails with the error "off"`: {
			When: []ActionCondition{{Arg: "arg0", Op: "not_equals", Value: "x\n"}}, Skip: &ActionSkip{Error: "off"},
		},
		"for every call, f does not run and returns \"8208\", the value of sub\uFFFDtotal (arg1)": {Skip: &ActionSkip{Returns: []string{"8208", "arg1"}}},
		`for every call, f runs with code (arg0) set to "1" and arg2 set to "2"`:                  {SetArgs: map[string]string{"arg2": "2", "arg0": "1"}},
	} {
		action.Function = "f"
		require.Equal(t, want, describeAction(action, parameters))
	}
}

func TestLongChangeIsShownInFullBeforeTheChoice(t *testing.T) {
	for _, protocol := range []string{"2025-06-18", "2026-07-28"} {
		t.Run(protocol, func(t *testing.T) {
			tracer, _, obi := startActionOBI(t, true)
			tracer.matched = 1
			var shown []string
			stop := true
			session := connectPerson(t, obi.URL, protocol, func(form *mcp.ElicitParams) *mcp.ElicitResult {
				require.True(t, tracer.attached.DryRun)
				shown = append(shown, form.Message)
				if len(shown) == 1 {
					require.Equal(t, []any{approvalKeep, approvalNext}, formChoices(form))
				} else if stop {
					return choose(approvalKeep)
				}
				return approve(form)
			})
			long := bypassCoupon()
			long["when"] = []map[string]any{{"arg": "arg0", "value": strings.Repeat("FROG ", 60) + "END"}}
			preview := callToolOK[actionOutput](t, session, "preview_action", long)
			apply := map[string]any{"rule_id": preview.RuleID}

			require.True(t, callTool(t, session, "apply_action", apply).IsError, "going on to the next page is not an approval")
			require.True(t, tracer.attached.DryRun)

			shown, stop = nil, false
			callToolOK[actionOutput](t, session, "apply_action", apply)
			require.False(t, tracer.attached.DryRun)
			require.Greater(t, len(shown), 1)
			require.Contains(t, strings.Join(shown, "\n"), "END")
			require.Contains(t, shown[len(shown)-1], "Where: ")
		})
	}
}

func TestWrapFitsTheForm(t *testing.T) {
	require.Equal(t, []string{"short text"}, wrap("short text"))
	for _, text := range []string{
		strings.Repeat("word ", 50) + "end",
		"name " + strings.Repeat("x", 3*approvalLineWidth),
		strings.Repeat("\u6f22", approvalLineWidth),
		strings.Repeat("y", approvalLineWidth) + " z",
	} {
		lines := wrap(text)
		for _, line := range lines {
			require.LessOrEqual(t, displayWidth(line), approvalLineWidth)
		}
		require.Equal(t, strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(strings.Join(lines, ""), " ", ""))
	}
}

func TestApprovalFormMustBeComplete(t *testing.T) {
	preview := ruleState{
		Service: json.RawMessage(`[{"k8s_namespace":"shop","k8s_deployment_name":"checkout"}]`),
		Actions: []Action{{Function: "f", DryRun: true, Skip: &ActionSkip{}}},
	}
	previews := []obiResult[ruleState]{{client: &obiClient{name: "node-a"}, value: preview}}
	form, err := newApprovalForm(previews, time.Hour, nil)
	require.NoError(t, err)
	require.Len(t, form.pages, 1)
	require.Contains(t, strings.ReplaceAll(form.pages[0], "\n", " "), "k8s_deployment_name=checkout and k8s_namespace=shop")

	other := preview
	other.Actions = []Action{{Function: "g", DryRun: true, Skip: &ActionSkip{}}}
	require.Error(t, checkSamePreview(append(previews, obiResult[ruleState]{value: other})))

	previews[0].value.Actions[0].Skip.Error = strings.Repeat("x", approvalLineWidth*approvalPageLines*maxApprovalPages)
	_, err = newApprovalForm(previews, time.Hour, nil)
	require.ErrorContains(t, err, "too long")
}
