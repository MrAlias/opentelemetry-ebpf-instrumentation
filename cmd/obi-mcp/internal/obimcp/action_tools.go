// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultPreviewMinutes = 15
	defaultActionMinutes  = 30
	maxActionMinutes      = 240
)

func (s *service) addActionTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "preview_action",
		Description: "Prepare a mitigation for a function and count the calls it would change, without changing anything. Skip the function and return chosen values or fail with an error, or run it with replaced arguments. When the function always returns the same value for certain arguments, prefer to match those arguments and return that value: callers then notice no difference. Call describe_function first for the names of the arguments, the results, and whether it can fail. A function can have one action at a time: pass rule_id to change an earlier preview.",
		Annotations: &mcp.ToolAnnotations{Title: "Preview an action", DestructiveHint: new(false), OpenWorldHint: new(false)},
	}, s.previewAction)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "apply_action",
		Description: "Make a previewed action change the running service, exactly as it was previewed. The MCP client asks the person to approve it first, every time, and nothing changes without their answer. Refused until the preview has matched a call. Call it again on a live action to restart its time limit. remove_instrumentation undoes it from the next call on.",
		Annotations: &mcp.ToolAnnotations{Title: "Change a running service", DestructiveHint: new(true), OpenWorldHint: new(false)},
	}, s.applyAction)
}

type previewActionInput struct {
	Service    Selector          `json:"service" jsonschema:"processes to change; all of its fields must match"`
	Function   string            `json:"function" jsonschema:"exact name from find_functions"`
	Name       string            `json:"name" jsonschema:"short purpose in lower case letters, digits and dashes, such as bypass-coupon"`
	When       []ActionCondition `json:"when,omitempty" jsonschema:"change only calls that satisfy all of these conditions, at most 4; without any, every call changes"`
	Skip       *ActionSkip       `json:"skip,omitempty" jsonschema:"return or fail without running the function; exactly one of skip and set_args is required"`
	SetArgs    map[string]string `json:"set_args,omitempty" jsonschema:"arguments to replace before the function runs, such as {\"arg0\": \"100\"}; takes the same values as skip.returns"`
	TTLMinutes int               `json:"ttl_minutes,omitempty" jsonschema:"minutes until the preview stops on its own; 15 by default and at most 60"`
	RuleID     string            `json:"rule_id,omitempty" jsonschema:"earlier preview to replace with this one, which keeps the ID and counts calls from zero; a live action is never replaced"`
}

type actionOutput struct {
	RuleID      string         `json:"rule_id"`
	ActiveSince string         `json:"active_since,omitempty" jsonschema:"when the action went live; pass it as started_after to see only traces from after this change"`
	Rules       []RuleInstance `json:"rules"`
	NextStep    string         `json:"next_step"`
	OBIErrors   []OBIError     `json:"obi_errors,omitempty"`

	CannotGoLive []OBIError `json:"cannot_go_live,omitempty" jsonschema:"where apply_action will fail, and why"`
}

func (s *service) previewAction(ctx context.Context, request *mcp.CallToolRequest, input previewActionInput) (*mcp.CallToolResult, actionOutput, error) {
	var output actionOutput
	if err := validateRule(input.Name, input.TTLMinutes); err != nil {
		return nil, output, err
	}
	if (input.Skip == nil) == (len(input.SetArgs) == 0) {
		return nil, output, errors.New("exactly one of skip and set_args is required")
	}
	results, failed, err := s.matchingProcesses(ctx, input.Service)
	if err != nil {
		return nil, output, err
	}
	if err := checkFunctionsExist(results, []string{input.Function}); err != nil {
		return nil, output, err
	}
	if err := checkNoOtherAction(ctx, results, input.RuleID, input.Function); err != nil {
		return nil, output, err
	}
	service, err := json.Marshal([]Selector{input.Service})
	if err != nil {
		return nil, output, err
	}
	ttl := time.Duration(boundedDefault(input.TTLMinutes, defaultPreviewMinutes, maxTTLMinutes)) * time.Minute
	action := Action{
		Name: input.Name, Function: input.Function, When: input.When, Skip: input.Skip, SetArgs: input.SetArgs,
		DryRun: true, TTL: ttl.String(),
	}
	targets := actionTargets(results, service, action)
	output.RuleID = newRuleID(input.Name)
	if input.RuleID != "" {
		output.RuleID = input.RuleID
		if err := s.replacePreview(ctx, input.RuleID, targets); err != nil {
			return nil, output, err
		}
	}

	var applied []appliedAction
	applied, output.OBIErrors, err = applyActions(ctx, output.RuleID, ttl, targets)
	if err != nil {
		return nil, output, err
	}
	output.OBIErrors = slices.Concat(failed, output.OBIErrors)
	output.Rules = actionRules(applied)
	output.CannotGoLive = liveActionProblems(ctx, applied, input.Service, input.Function)
	output.NextStep = "Nothing has changed yet. Wait for traffic, then compare matched with calls in list_instrumentation. Call apply_action once the matched calls are the ones you intend to change."
	if hasActionStatus(applied, "pending") {
		output.NextStep = "The preview is still loading. Poll list_instrumentation until it is attached."
	}
	if len(output.CannotGoLive) != 0 {
		output.NextStep += " It cannot go live everywhere: see cannot_go_live."
	}
	if !canAskPerson(request) {
		output.NextStep += " You cannot call apply_action from this MCP client, because it cannot ask a person for approval: the user can make the preview live in the web interface of obi-mcp."
	}
	return nil, output, nil
}

// replacePreview checks that the rule is only a preview, and removes it where the new one will not overwrite it.
func (s *service) replacePreview(ctx context.Context, ruleID string, targets []actionTarget) error {
	if !strings.HasPrefix(ruleID, rulePrefix) {
		return errors.New("only a preview from preview_action can be replaced")
	}
	previews, failed, err := s.findActions(ctx, ruleID)
	if err != nil {
		return err
	}
	if len(failed) != 0 {
		return fmt.Errorf("OBI %s did not answer, so the action may be live there: %s", failed[0].OBI, failed[0].Error)
	}
	if slices.ContainsFunc(previews, func(preview obiResult[ruleState]) bool { return !preview.value.Actions[0].DryRun }) {
		return fmt.Errorf("%s is live; remove_instrumentation restores the original behavior, then preview the new action", ruleID)
	}
	for _, preview := range previews {
		if slices.ContainsFunc(targets, func(target actionTarget) bool { return target.client.name == preview.client.name }) {
			continue
		}
		if err := preview.client.deleteRule(ctx, ruleID); err != nil {
			return err
		}
	}
	return nil
}

// checkNoOtherAction protects existing actions, because OBI can silently detach one in favor of a newer rule.
func checkNoOtherAction(ctx context.Context, results []obiResult[[]processSymbols], ruleID, function string) error {
	pids := make(map[*obiClient][]int, len(results))
	clients := make([]*obiClient, 0, len(results))
	for _, result := range results {
		clients = append(clients, result.client)
		for i := range result.value {
			pids[result.client] = append(pids[result.client], result.value[i].PID)
		}
	}
	for _, result := range queryAll(clients, func(client *obiClient) ([]ruleState, error) { return client.rules(ctx) }) {
		if result.err != nil {
			return fmt.Errorf("OBI %s: checking for other actions: %w", result.client.name, result.err)
		}
		for i := range result.value {
			rule := &result.value[i]
			if rule.ID == ruleID {
				continue
			}
			for _, action := range rule.ActionResults {
				if action.Status == "attached" && action.Function == function && slices.Contains(pids[result.client], action.PID) {
					return otherActionError(rule.ID, action.DryRun)
				}
			}
		}
	}
	return nil
}

func otherActionError(ruleID string, preview bool) error {
	switch {
	case !strings.HasPrefix(ruleID, rulePrefix):
		return fmt.Errorf("rule %s, which this server did not create, already has an action on this function; ask the user about it", ruleID)
	case preview:
		return fmt.Errorf("%s already previews an action on this function; pass it as rule_id to replace it", ruleID)
	default:
		return fmt.Errorf("%s is live on this function; remove_instrumentation restores the original behavior, then preview the new action", ruleID)
	}
}

// liveActionProblems warns early about processes that only support previews.
func liveActionProblems(ctx context.Context, applied []appliedAction, selector Selector, function string) []OBIError {
	clients := make([]*obiClient, 0, len(applied))
	for i := range applied {
		clients = append(clients, applied[i].target.client)
	}
	var problems []OBIError
	for _, result := range queryAll(clients, func(client *obiClient) ([]processSignature, error) {
		return client.signatures(ctx, selector, function)
	}) {
		for _, process := range result.value {
			if process.Signature == nil || process.Signature.LiveError == "" {
				continue
			}
			problem := OBIError{OBI: result.client.name, Error: process.Signature.LiveError}
			if !slices.Contains(problems, problem) {
				problems = append(problems, problem)
			}
		}
	}
	return problems
}

type applyActionInput struct {
	RuleID     string `json:"rule_id" jsonschema:"ID that preview_action returned"`
	TTLMinutes int    `json:"ttl_minutes,omitempty" jsonschema:"minutes until the original behavior returns on its own; 30 by default and at most 240"`
}

// applyAction runs twice: the first call asks the person, and the client repeats it with their answer.
func (s *service) applyAction(ctx context.Context, request *mcp.CallToolRequest, input applyActionInput) (*mcp.CallToolResult, actionOutput, error) {
	if key := request.Params.RequestState; key != "" {
		return s.answerApproval(ctx, key, request.Params.InputResponses)
	}
	if !canAskPerson(request) {
		return nil, actionOutput{}, errors.New(noApprovalClient)
	}
	if !strings.HasPrefix(input.RuleID, rulePrefix) {
		return nil, actionOutput{}, errors.New("only an action from preview_action can be applied")
	}
	if input.TTLMinutes < 0 || input.TTLMinutes > maxActionMinutes {
		return nil, actionOutput{}, fmt.Errorf("ttl_minutes must be at most %d", maxActionMinutes)
	}
	previews, failed, err := s.findActions(ctx, input.RuleID)
	if err != nil {
		return nil, actionOutput{}, err
	}
	if err := checkSamePreview(previews); err != nil {
		return nil, actionOutput{}, err
	}
	if err := checkPreviewMatched(previews); err != nil {
		return nil, actionOutput{}, err
	}

	ttl := time.Duration(boundedDefault(input.TTLMinutes, defaultActionMinutes, maxActionMinutes)) * time.Minute
	form, err := newApprovalForm(previews, ttl, parameterNames(ctx, previews))
	if err != nil {
		return nil, actionOutput{}, err
	}
	pending := pendingAction{form: form, ruleID: input.RuleID, ttl: ttl, unavailable: failed}
	for i := range previews {
		live := previews[i].value.Actions[0]
		live.DryRun, live.TTL = false, ttl.String()
		pending.targets = append(pending.targets, actionTarget{client: previews[i].client, service: previews[i].value.Service, action: live})
	}
	return s.approvals.askPerson(pending), actionOutput{}, nil
}

func (s *service) answerApproval(ctx context.Context, key string, responses mcp.InputResponseMap) (*mcp.CallToolResult, actionOutput, error) {
	pending, ok := s.approvals.take(key)
	if !ok {
		return nil, actionOutput{}, errors.New("the answer came too late, so nothing was changed; check the preview and call apply_action again")
	}
	if err := pending.form.check(responses); err != nil {
		return nil, actionOutput{}, err
	}
	if len(pending.form.pages) > 1 {
		pending.form.pages = pending.form.pages[1:]
		return s.approvals.askPerson(pending), actionOutput{}, nil
	}
	output, err := applyPending(ctx, pending)
	return nil, output, err
}

func applyPending(ctx context.Context, pending pendingAction) (actionOutput, error) {
	output := actionOutput{RuleID: pending.ruleID}
	applied, failed, err := applyActions(ctx, pending.ruleID, pending.ttl, pending.targets)
	if err != nil {
		return output, err
	}
	output.OBIErrors = slices.Concat(pending.unavailable, failed)
	output.ActiveSince = activeSince()
	output.Rules = actionRules(applied)
	output.NextStep = applyNextStep(applied, len(output.OBIErrors) != 0)
	return output, nil
}

// checkSamePreview makes sure that one message can describe the action on every OBI.
func checkSamePreview(previews []obiResult[ruleState]) error {
	first := previews[0].value
	for i := range previews {
		action := previews[i].value.Actions[0]
		action.DryRun, action.TTL = first.Actions[0].DryRun, first.Actions[0].TTL
		if !reflect.DeepEqual(action, first.Actions[0]) || !bytes.Equal(previews[i].value.Service, first.Service) {
			return errors.New("the preview differs between OBI instances; remove it and preview the action again")
		}
	}
	return nil
}

// parameterNames is best effort: the message also makes sense without the names from the source code.
func parameterNames(ctx context.Context, previews []obiResult[ruleState]) map[string]string {
	names := map[string]string{}
	var selectors []Selector
	if json.Unmarshal(previews[0].value.Service, &selectors) != nil || len(selectors) != 1 {
		return names
	}
	processes, err := previews[0].client.signatures(ctx, selectors[0], previews[0].value.Actions[0].Function)
	if err != nil {
		return names
	}
	for _, process := range processes {
		if process.Signature == nil {
			continue
		}
		for _, argument := range process.Signature.Args {
			names[argument.Name] = argument.Parameter
		}
	}
	return names
}

func applyNextStep(applied []appliedAction, incomplete bool) string {
	switch {
	case incomplete || hasActionStatus(applied, "error"):
		return "The action is not live in every process. Read the errors, then decide whether to keep it or call remove_instrumentation."
	case hasActionStatus(applied, "pending"):
		return "The action is still loading in some processes. Poll list_instrumentation until it is attached."
	default:
		return "The action is live. Measure its effect: call find_traces with started_after set to active_since, and wait_for_traces. Then call remove_instrumentation if it does not help or once a permanent fix is deployed."
	}
}

// findActions reads the action back from OBI, so that what goes live is what was previewed.
func (s *service) findActions(ctx context.Context, ruleID string) ([]obiResult[ruleState], []OBIError, error) {
	results, failed, err := queryOBI(ctx, s.obi, func(client *obiClient) ([]ruleState, error) { return client.rules(ctx) })
	if err != nil {
		return nil, nil, err
	}
	var found []obiResult[ruleState]
	for _, result := range results {
		for _, rule := range result.value {
			if rule.ID == ruleID && len(rule.Actions) == 1 {
				found = append(found, obiResult[ruleState]{client: result.client, value: rule})
			}
		}
	}
	if len(found) == 0 {
		return nil, nil, fmt.Errorf("no action has the ID %q; it may have expired, so preview it again", ruleID)
	}
	return found, failed, nil
}

func checkPreviewMatched(previews []obiResult[ruleState]) error {
	var calls, matched uint64
	for i := range previews {
		if !previews[i].value.Actions[0].DryRun {
			return nil
		}
		for _, result := range previews[i].value.ActionResults {
			calls += result.Calls
			matched += result.Matched
		}
	}
	if matched == 0 {
		return fmt.Errorf("the preview matched none of the %d calls it saw; wait for traffic, or preview other conditions with this rule_id", calls)
	}
	return nil
}

type actionTarget struct {
	client  *obiClient
	service json.RawMessage
	action  Action
}

type appliedAction struct {
	target actionTarget
	state  actionState
}

func actionTargets(results []obiResult[[]processSymbols], service json.RawMessage, action Action) []actionTarget {
	targets := make([]actionTarget, 0, len(results))
	for _, result := range results {
		targets = append(targets, actionTarget{client: result.client, service: service, action: action})
	}
	return targets
}

// applyActions removes the rule wherever it changed nothing, and fails when that is everywhere.
func applyActions(ctx context.Context, ruleID string, ttl time.Duration, targets []actionTarget) ([]appliedAction, []OBIError, error) {
	byClient := make(map[*obiClient]actionTarget, len(targets))
	clients := make([]*obiClient, 0, len(targets))
	for _, target := range targets {
		byClient[target.client] = target
		clients = append(clients, target.client)
	}
	succeeded, failed, err := splitErrors(queryAll(clients, func(client *obiClient) (actionState, error) {
		target := byClient[client]
		state, err := client.applyAction(ctx, ruleID, target.service, target.action, ttl)
		if err == nil {
			err = state.failure()
		}
		if err != nil {
			err = errors.Join(err, deleteDetached(ctx, client, ruleID))
		}
		return state, err
	}))
	if err != nil {
		return nil, nil, err
	}
	applied := make([]appliedAction, 0, len(succeeded))
	for _, result := range succeeded {
		applied = append(applied, appliedAction{target: byClient[result.client], state: result.value})
	}
	return applied, failed, nil
}

func actionRules(applied []appliedAction) []RuleInstance {
	rules := make([]RuleInstance, 0, len(applied))
	for i := range applied {
		state := &applied[i].state
		rules = append(rules, ruleInstance(applied[i].target.client, &ruleState{
			ID: state.ID, ExpiresAt: state.ExpiresAt, Probes: []Probe{},
			Actions: []Action{applied[i].target.action}, ActionResults: state.Results,
		}))
	}
	return rules
}

func hasActionStatus(applied []appliedAction, status string) bool {
	return slices.ContainsFunc(applied, func(a appliedAction) bool {
		return slices.ContainsFunc(a.state.Results, func(result ActionResult) bool { return result.Status == status })
	})
}
