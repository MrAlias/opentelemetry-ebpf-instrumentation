// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
)

var ErrActionsDisabled = errors.New("dynamic actions are disabled, set dynamic_instrumentation.allow_actions to true")

// ActionTracer is implemented by tracers that can change how a function executes.
type ActionTracer interface {
	AttachLiveAction(app.PID, *config.DynamicActionSpec, time.Time) (io.Closer, error)
}

type ActionResult struct {
	PID      int    `json:"pid"`
	Name     string `json:"name"`
	Function string `json:"function"`
	// FunctionName is a readable form of a mangled C++ or Rust function.
	FunctionName     string    `json:"function_name,omitempty"`
	ServiceName      string    `json:"service_name"`
	ServiceNamespace string    `json:"service_namespace"`
	Rule             string    `json:"rule"`
	DryRun           bool      `json:"dry_run"`
	Status           string    `json:"status"`
	Error            string    `json:"error,omitempty"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
	// Calls and Matched count since the action was attached. Matched calls are
	// the ones changed, or that would be changed in a dry run.
	Calls   uint64 `json:"calls"`
	Matched uint64 `json:"matched"`
}

type actionAttachment struct {
	spec    config.DynamicActionSpec
	rule    string
	expires time.Time
	result  ActionResult
	link    io.Closer
}

// reconcileActionsLocked attaches the actions that rules request and detaches the rest.
func (m *Manager) reconcileActionsLocked() error {
	desired := map[dynamicKey]bool{}
	var joined error
	for _, id := range m.ruleIDsLocked() {
		rule := m.rules[id]
		if len(rule.definition.Actions) == 0 {
			continue
		}
		previous := rule.actions
		rule.actions = nil
		pids := m.matchingPIDsLocked(rule.definition.Service)
		for _, pid := range pids {
			for i := range rule.definition.Actions {
				action := &rule.definition.Actions[i]
				rule.actions = append(rule.actions, m.applyActionLocked(id, pid, action, rule.actionExpiry(action), desired))
			}
		}
		if len(pids) == 0 {
			rule.actions = []ActionResult{{Rule: id, Status: "pending", Error: "no matching process discovered"}}
		}
		if strings.HasPrefix(id, "config/") {
			logActionFailures(rule.actions, previous)
		}
		m.rules[id] = rule
	}
	for key := range m.actions {
		if !desired[key] {
			joined = errors.Join(joined, m.removeActionLocked(key, "rule removed"))
		}
	}
	return joined
}

// actionExpiry is never later than the expiry of the rule, so the deadline that the
// kernel enforces covers both.
func (r *ruleState) actionExpiry(action *config.DynamicActionSpec) time.Time {
	expires := r.appliedAt.Add(action.EffectiveTTL())
	if r.lease != nil && r.lease.expiresAt.Before(expires) {
		return r.lease.expiresAt
	}
	return expires
}

func (m *Manager) applyActionLocked(rule string, pid int, action *config.DynamicActionSpec, expires time.Time, desired map[dynamicKey]bool) ActionResult {
	result := m.actionResultLocked(rule, pid, action)
	result.ExpiresAt = expires
	fail := func(err error) ActionResult {
		result.Status = "error"
		result.Error = err.Error()
		return result
	}

	key := dynamicKey{pid: pid, function: action.Function}
	if desired[key] || m.heldByOtherRuleLocked(key, rule) {
		return fail(errors.New("function already has an action"))
	}
	if !m.now().Before(expires) {
		result.Status = "expired"
		return result
	}
	bound, ready := m.targets[pid]
	if !ready {
		result.Status = "pending"
		return result
	}
	if identity, err := m.identity(pid); err != nil || identity != bound.identity {
		return fail(ErrTargetGone)
	}

	if current := m.actions[key]; current != nil {
		if current.rule == rule && current.expires.Equal(expires) && reflect.DeepEqual(current.spec, *action) {
			desired[key] = true
			current.result.ServiceName, current.result.ServiceNamespace = result.ServiceName, result.ServiceNamespace
			return current.result
		}
		if err := m.removeActionLocked(key, "rule replaced"); err != nil {
			return fail(err)
		}
	}
	if len(m.dynamic)+len(m.actions) >= m.maxProbes {
		return fail(errors.New("dynamic probe limit reached"))
	}
	tracer, ok := bound.tracer.(ActionTracer)
	if !ok {
		return fail(errors.New("actions are not supported for this process"))
	}
	link, err := tracer.AttachLiveAction(app.PID(pid), action, expires)
	if err != nil {
		return fail(err)
	}
	result.Status = "attached"
	desired[key] = true
	m.actions[key] = &actionAttachment{spec: *action, rule: rule, expires: expires, result: result, link: link}
	slog.Warn("dynamic action attached", "rule", rule, "action", action.Name, "pid", pid,
		"function", action.Function, "dry_run", action.DryRun, "expires", expires)
	return result
}

// heldByOtherRuleLocked reports whether another rule attached an action to the function and
// still requests one, so a new rule never displaces it.
func (m *Manager) heldByOtherRuleLocked(key dynamicKey, rule string) bool {
	current := m.actions[key]
	if current == nil || current.rule == rule {
		return false
	}
	holder, exists := m.rules[current.rule]
	if !exists || !slices.Contains(m.matchingPIDsLocked(holder.definition.Service), key.pid) {
		return false
	}
	return slices.ContainsFunc(holder.definition.Actions, func(action config.DynamicActionSpec) bool {
		return action.Function == key.function && m.now().Before(holder.actionExpiry(&action))
	})
}

func (m *Manager) actionResultLocked(rule string, pid int, action *config.DynamicActionSpec) ActionResult {
	service := m.serviceLocked(pid)
	return ActionResult{
		PID: pid, Name: action.Name, Function: action.Function, FunctionName: readableName(action.Function), Rule: rule, DryRun: action.DryRun,
		ServiceName: service.uid.Name, ServiceNamespace: service.uid.Namespace,
	}
}

func (m *Manager) removeActionLocked(key dynamicKey, reason string) error {
	attachment := m.actions[key]
	result := attachment.withCounts()
	if err := attachment.link.Close(); err != nil {
		return err
	}
	delete(m.actions, key)
	slog.Warn("dynamic action removed", "rule", attachment.rule, "action", attachment.spec.Name, "pid", key.pid,
		"function", key.function, "reason", reason, "calls", result.Calls, "matched", result.Matched)
	return nil
}

func (a *actionAttachment) withCounts() ActionResult {
	result := a.result
	counter, ok := a.link.(interface {
		Counts() (calls, matched uint64, err error)
	})
	if !ok {
		return result
	}
	var err error
	if result.Calls, result.Matched, err = counter.Counts(); err != nil {
		slog.Warn("reading dynamic action counters", "action", a.spec.Name, "error", err)
	}
	return result
}

func (m *Manager) actionExpiredLocked() bool {
	for _, attachment := range m.actions {
		if !m.now().Before(attachment.expires) {
			return true
		}
	}
	return false
}

// appliedAtLocked keeps the deadline of an unchanged configuration rule, so editing
// another rule does not extend it.
func (m *Manager) appliedAtLocked(rule config.DynamicInstrumentationRule, previous []ruleState) time.Time {
	for _, state := range previous {
		if reflect.DeepEqual(state.definition, rule) {
			return state.appliedAt
		}
	}
	return m.now()
}

// actionResultsLocked refreshes the counters of the results that are attached.
func (m *Manager) actionResultsLocked(results []ActionResult) []ActionResult {
	refreshed := slices.Clone(results)
	for i, result := range refreshed {
		current := m.actions[dynamicKey{pid: result.PID, function: result.Function}]
		if current != nil && result.Status == "attached" && current.rule == result.Rule {
			refreshed[i] = current.withCounts()
		}
	}
	return refreshed
}

func (m *Manager) ruleActions(id string) []ActionResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.actionResultsLocked(m.rules["api/"+id].actions)
}

// ListActions returns the actions that are currently attached.
func (m *Manager) ListActions(criteria services.GlobDefinitionCriteria) []ActionResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	results := []ActionResult{}
	for key, attachment := range m.actions {
		if len(criteria) == 0 || (m.matches[key.pid] != nil && m.matches[key.pid](criteria)) {
			results = append(results, attachment.withCounts())
		}
	}
	slices.SortFunc(results, func(a, b ActionResult) int {
		if a.PID != b.PID {
			return a.PID - b.PID
		}
		return strings.Compare(a.Function, b.Function)
	})
	return results
}

func logActionFailures(results, previous []ActionResult) {
	for _, result := range results {
		if result.Status == "error" && !slices.Contains(previous, result) {
			slog.Warn("dynamic action failed", "rule", result.Rule, "action", result.Name, "pid", result.PID,
				"function", result.Function, "error", result.Error)
		}
	}
}
