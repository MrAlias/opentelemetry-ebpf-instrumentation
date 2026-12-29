// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package liveprober // import "go.opentelemetry.io/obi/pkg/liveprober"

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gobwas/glob"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
)

type SymbolResolver interface {
	ResolveLiveSymbols(app.PID, string) ([]string, error)
}

type ProcessMatcher func(services.GlobDefinitionCriteria) bool

type ProbeResult struct {
	PID      int    `json:"pid"`
	Function string `json:"function"`
	// FunctionName is a readable form of a mangled C++ or Rust function.
	FunctionName     string `json:"function_name,omitempty"`
	SpanName         string `json:"span_name"`
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace"`
	Language         string `json:"language,omitempty"`
	Status           string `json:"status"`
	Error            string `json:"error,omitempty"`
}

type ruleSnapshot struct {
	ID         string
	Origin     string
	Editable   bool
	Definition config.DynamicInstrumentationRule
	Results    []ProbeResult
	Actions    []ActionResult
	// PIDs are the processes that the rule selects.
	PIDs      []int
	ExpiresAt time.Time
}

type dynamicKey struct {
	pid      int
	function string
}
type dynamicAttachment struct {
	cookie uint64
	result ProbeResult
	span   config.CustomSpanSpec
	link   io.Closer
}

type ruleState struct {
	matched    []int
	definition config.DynamicInstrumentationRule
	results    []ProbeResult
	actions    []ActionResult
	appliedAt  time.Time
	lease      *ruleLease
}

// ruleLease is compared by identity so a timer that already fired cannot remove
// the rule that replaced its own.
type ruleLease struct {
	expiresAt time.Time
	timer     *time.Timer
}

func (l *ruleLease) stop() {
	if l != nil {
		l.timer.Stop()
	}
}

func (m *Manager) Configure(cfg config.DynamicInstrumentationConfig, symbols SymbolResolver, metrics imetrics.Reporter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.symbols = symbols
	m.maxProbes = cfg.MaxProbes
	m.requestTimeout = cfg.RequestTimeout
	m.allowActions = cfg.AllowActions
	if metrics != nil {
		m.metrics = metrics
	}
}

func (m *Manager) Changed() <-chan struct{} { return m.changed }

func (m *Manager) notifyLocked() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
	close(m.updated)
	m.updated = make(chan struct{})
}

// ObserveProcess retains the discovery pipeline's matcher, including its enriched metadata.
func (m *Manager) ObserveProcess(pid int, match ProcessMatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.matches[pid] = match
}

// SetProcessExcluded records that the configuration keeps OBI from instrumenting the process.
func (m *Manager) SetProcessExcluded(pid int, excluded bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if excluded {
		m.excluded[pid] = true
	} else {
		delete(m.excluded, pid)
	}
}

// SetProcessMetadata retains the discovery metadata, keyed by the service selector fields it matches.
func (m *Manager) SetProcessMetadata(pid int, metadata map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.metadata[pid] = metadata
}

// serviceLocked prefers the target's live attributes, because Kubernetes metadata
// can rename a service after its target is registered.
func (m *Manager) serviceLocked(pid int) dynamicService {
	current := m.targets[pid].service
	if current == nil {
		return m.services[pid]
	}
	service := current()
	return dynamicService{uid: service.UID, language: service.SDKLanguage.String()}
}

func (m *Manager) Selection(pid int) services.GlobDefinitionCriteria {
	m.mu.Lock()
	defer m.mu.Unlock()
	match := m.matches[pid]
	if match == nil {
		return nil
	}
	var criteria services.GlobDefinitionCriteria
	for _, id := range m.ruleIDsLocked() {
		rule := m.rules[id]
		for _, selector := range rule.definition.Service {
			if match(services.GlobDefinitionCriteria{selector}) {
				criteria = append(criteria, selector)
			}
		}
	}
	return criteria
}

func (m *Manager) SetService(pid int, service svc.Attrs) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.services[pid] = dynamicService{uid: service.UID, language: service.SDKLanguage.String()}
	for key, attachment := range m.dynamic {
		if key.pid != pid {
			continue
		}
		updated := m.resultLocked(pid, key.function, attachment.result.SpanName)
		updated.Status = attachment.result.Status
		m.reportInvocationsLocked(attachment.cookie, pid, key.function, attachment.link)
		if updated == attachment.result {
			continue
		}
		m.reportProbe(attachment.result, 0)
		m.reportProbe(updated, 1)
		attachment.result = updated
	}
	if err := m.reconcileLocked(); err != nil {
		slog.Warn("reconciling dynamic instrumentation", "error", err)
	}
	m.notifyLocked()
}

func (m *Manager) ApplyRule(id string, rule config.DynamicInstrumentationRule) ([]ProbeResult, error) {
	return m.ApplyRuleWithTTL(id, rule, 0)
}

// ApplyRuleWithTTL removes the rule after ttl. A zero ttl keeps it until it is deleted.
func (m *Manager) ApplyRuleWithTTL(id string, rule config.DynamicInstrumentationRule, ttl time.Duration) ([]ProbeResult, error) {
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("dynamic instrumentation is shutting down")
	}
	if len(rule.Actions) > 0 && !m.allowActions {
		return nil, ErrActionsDisabled
	}
	key := "api/" + id
	m.rules[key].lease.stop()
	m.rules[key] = ruleState{definition: rule, appliedAt: m.now(), lease: m.newLeaseLocked(key, ttl)}
	m.restoreRuleLocked(rule)
	err := m.reconcileLocked()
	m.notifyLocked()
	return slices.Clone(m.rules[key].results), err
}

func (m *Manager) newLeaseLocked(key string, ttl time.Duration) *ruleLease {
	if ttl <= 0 {
		return nil
	}
	lease := &ruleLease{expiresAt: time.Now().Add(ttl)}
	lease.timer = time.AfterFunc(ttl, func() { m.expireRule(key, lease) })
	return lease
}

func (m *Manager) expireRule(key string, lease *ruleLease) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.rules[key].lease != lease {
		return
	}
	delete(m.rules, key)
	if err := m.reconcileLocked(); err != nil {
		slog.Warn("removing expired dynamic instrumentation rule", "rule", key, "error", err)
	}
	m.notifyLocked()
}

func (m *Manager) restoreRuleLocked(rule config.DynamicInstrumentationRule) {
	for _, span := range rule.Spans {
		var pattern glob.Glob
		if span.IsAnyFunction() {
			pattern, _ = glob.Compile(span.FunctionSymbol())
		}
		for key := range m.suppressed {
			if key.function != span.TargetIdentifier() && (pattern == nil || !pattern.Match(key.function)) {
				continue
			}
			if match := m.matches[key.pid]; match != nil && match(rule.Service) {
				delete(m.suppressed, key)
			}
		}
	}
}

func (m *Manager) SetConfigRules(rules []config.DynamicInstrumentationRule) error {
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("dynamic instrumentation is shutting down")
	}
	var previous []ruleState
	for id, state := range m.rules {
		if len(id) >= 7 && id[:7] == "config/" {
			previous = append(previous, state)
			delete(m.rules, id)
		}
	}
	for i, rule := range rules {
		if len(rule.Actions) > 0 && !m.allowActions {
			slog.Warn("ignoring dynamic actions", "rule", i, "error", ErrActionsDisabled)
			rule.Actions = nil
		}
		m.restoreRuleLocked(rule)
		m.rules[fmt.Sprintf("config/%d", i)] = ruleState{definition: rule, appliedAt: m.appliedAtLocked(rule, previous)}
	}
	err := m.reconcileLocked()
	m.notifyLocked()
	return err
}

func (m *Manager) DeleteRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := "api/" + id
	m.rules[key].lease.stop()
	delete(m.rules, key)
	err := m.reconcileLocked()
	m.notifyLocked()
	return err
}

func (m *Manager) RuleResults(id string) ([]ProbeResult, <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.rules["api/"+id].results), m.updated
}

func (m *Manager) ruleExpiry(id string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if lease := m.rules["api/"+id].lease; lease != nil {
		return lease.expiresAt
	}
	return time.Time{}
}

func (m *Manager) listRules() []ruleSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	rules := make([]ruleSnapshot, 0, len(m.rules))
	for _, key := range m.ruleIDsLocked() {
		origin, id, _ := strings.Cut(key, "/")
		if origin == "config" {
			id = key
		}
		state := m.rules[key]
		snapshot := ruleSnapshot{
			ID:         id,
			Origin:     origin,
			Editable:   origin == "api",
			Definition: state.definition,
			Results:    slices.Clone(state.results),
			Actions:    m.actionResultsLocked(state.actions),
			PIDs:       slices.Clone(state.matched),
		}
		if state.lease != nil {
			snapshot.ExpiresAt = state.lease.expiresAt
		}
		rules = append(rules, snapshot)
	}
	return rules
}

func (m *Manager) ruleIDsLocked() []string {
	ids := make([]string, 0, len(m.rules))
	for id := range m.rules {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// RefreshMatches observes selector metadata changes without reparsing unchanged targets.
func (m *Manager) RefreshMatches() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if m.actionExpiredLocked() {
		if err := m.reconcileLocked(); err != nil {
			slog.Warn("reconciling dynamic instrumentation", "error", err)
		}
		m.notifyLocked()
	}
	symbolsChanged := false
	for _, target := range m.targets {
		if resolver, ok := target.tracer.(interface{ LiveSymbolsChanged() bool }); ok {
			symbolsChanged = resolver.LiveSymbolsChanged() || symbolsChanged
		}
	}
	if symbolsChanged {
		if err := m.reconcileLocked(); err != nil {
			slog.Warn("reconciling dynamic instrumentation", "error", err)
		}
		m.notifyLocked()
		return
	}
	for _, rule := range m.rules {
		if !slices.Equal(rule.matched, m.matchingPIDsLocked(rule.definition.Service)) {
			if err := m.reconcileLocked(); err != nil {
				slog.Warn("reconciling dynamic instrumentation", "error", err)
			}
			m.notifyLocked()
			return
		}
	}
}

func (m *Manager) matchingPIDsLocked(criteria services.GlobDefinitionCriteria) []int {
	var pids []int
	for pid, match := range m.matches {
		if match(criteria) {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids
}

func (m *Manager) reconcileLocked() error {
	desired := map[dynamicKey]config.CustomSpanSpec{}
	joined := m.reconcileActionsLocked()
	for _, id := range m.ruleIDsLocked() {
		rule := m.rules[id]
		previousResults := rule.results
		rule.results = nil
		rule.matched = m.matchingPIDsLocked(rule.definition.Service)
		for _, pid := range rule.matched {
			bound, ready := m.targets[pid]
			var identityErr error
			if ready {
				identity, err := m.identity(pid)
				if err != nil || identity != bound.identity {
					identityErr = ErrTargetGone
				}
			}
			for _, span := range rule.definition.Spans {
				result := m.resultLocked(pid, span.TargetIdentifier(), span.Name)
				if !ready {
					result.Status = "pending"
					rule.results = append(rule.results, result)
					continue
				}
				if identityErr != nil {
					result.Status = "error"
					result.Error = identityErr.Error()
					rule.results = append(rule.results, result)
					continue
				}
				names := []string{span.TargetIdentifier()}
				if span.IsAnyFunction() {
					resolver, ok := bound.tracer.(SymbolResolver)
					var err error
					if !ok {
						err = errors.New("target cannot resolve symbols")
					} else {
						names, err = resolver.ResolveLiveSymbols(app.PID(pid), span.FunctionSymbol())
					}
					if err != nil {
						result.Status = "error"
						result.Error = err.Error()
						rule.results = append(rule.results, result)
						continue
					}
				}
				for _, name := range names {
					key := dynamicKey{pid: pid, function: name}
					concrete := span
					if concrete.IsFunctionSpan() {
						concrete.On.FunctionSpan = name
					} else if concrete.IsFunctionNoRet() {
						concrete.On.FunctionNoRet = name
					}
					result := m.resultLocked(pid, name, concrete.Name)
					if m.suppressed[key] {
						result.Status = "removed"
						rule.results = append(rule.results, result)
						continue
					}
					if prior, exists := desired[key]; exists && !reflect.DeepEqual(prior, concrete) {
						result.Status = "error"
						result.Error = "function already requested with a different span definition"
						rule.results = append(rule.results, result)
						continue
					}
					desired[key] = concrete
					current := m.dynamic[key]
					if current == nil || !reflect.DeepEqual(current.span, concrete) {
						if current == nil && len(m.dynamic)+len(m.actions) >= m.maxProbes {
							result.Status = "error"
							result.Error = "dynamic probe limit reached"
						} else {
							start, err := m.identity(pid)
							if err == nil && start != bound.identity {
								err = ErrTargetGone
							}
							if err == nil {
								m.nextCookie++
								cookie := m.nextCookie
								m.calls.open(cookie, m.now())
								var probe io.Closer
								probe, err = bound.tracer.AttachLiveSpan(app.PID(pid), bound.ns, &concrete, m.nextCookie, id, 1)
								if err == nil && current != nil {
									err = m.removeDynamicLocked(key)
									if err != nil {
										_ = probe.Close()
									}
								}
								if err != nil {
									m.calls.close(cookie)
								}
								if err == nil {
									m.calls.attached(cookie, m.now())
									result.Status = "attached"
									m.dynamic[key] = &dynamicAttachment{result: result, span: concrete, link: probe, cookie: m.nextCookie}
									m.reportProbe(result, 1)
									m.reportInvocationsLocked(m.nextCookie, pid, name, probe)
								}
							}
							if err != nil {
								result.Status = "error"
								result.Error = err.Error()
							}
						}
					} else {
						result = current.result
					}
					rule.results = append(rule.results, result)
				}
			}
		}
		if len(rule.results) == 0 && len(rule.definition.Spans) > 0 {
			rule.results = []ProbeResult{{Status: "pending", Error: "no matching process discovered"}}
		}
		if strings.HasPrefix(id, "config/") {
			for _, result := range rule.results {
				if result.Status == "error" && !slices.Contains(previousResults, result) {
					slog.Warn("dynamic instrumentation rule failed", "rule", id, "pid", result.PID,
						"function", result.Function, "span_name", result.SpanName, "error", result.Error)
				}
			}
		}
		m.rules[id] = rule
	}
	for key := range m.dynamic {
		if _, keep := desired[key]; !keep {
			joined = errors.Join(joined, m.removeDynamicLocked(key))
		}
	}
	return joined
}

func (m *Manager) resultLocked(pid int, function, name string) ProbeResult {
	service := m.serviceLocked(pid)
	return ProbeResult{
		PID: pid, Function: function, FunctionName: readableName(function), SpanName: name,
		ServiceName: service.uid.Name, ServiceNamespace: service.uid.Namespace, Language: service.language,
	}
}

func (m *Manager) removeDynamicLocked(key dynamicKey) error {
	a := m.dynamic[key]
	m.metrics.DynamicProbeInvocations(a.cookie, nil)
	if err := a.link.Close(); err != nil {
		return err
	}
	m.calls.close(a.cookie)
	m.reportProbe(a.result, 0)
	delete(m.dynamic, key)
	return nil
}

func (m *Manager) ListFunctions(criteria services.GlobDefinitionCriteria) []ProbeResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []ProbeResult{}
	for key, a := range m.dynamic {
		if len(criteria) == 0 || (m.matches[key.pid] != nil && m.matches[key.pid](criteria)) {
			out = append(out, a.result)
		}
	}
	slices.SortFunc(out, func(a, b ProbeResult) int {
		if a.PID != b.PID {
			return a.PID - b.PID
		}
		return strings.Compare(a.Function, b.Function)
	})
	return out
}

func (m *Manager) DeleteFunctions(criteria services.GlobDefinitionCriteria, pattern string) error {
	if len(criteria) == 0 {
		return errors.New("service selector is required")
	}
	if err := criteria.Validate(); err != nil {
		return err
	}
	if pattern == "" {
		return errors.New("function is required")
	}
	matcher, err := glob.Compile(pattern)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.dynamic {
		if (key.function == pattern || matcher.Match(key.function)) && m.matches[key.pid] != nil && m.matches[key.pid](criteria) {
			if err := m.removeDynamicLocked(key); err != nil {
				return err
			}
			m.suppressed[key] = true
		}
	}
	m.notifyLocked()
	return nil
}

// RuleJSON accepts exactly the same selector and span fields as the YAML configuration.
func RuleJSON(data []byte) (config.DynamicInstrumentationRule, error) {
	var rule config.DynamicInstrumentationRule
	err := decodeRuleJSON(data, &rule)
	return rule, err
}

func (m *Manager) reportProbe(result ProbeResult, value float64) {
	m.metrics.DynamicProbe(result.ServiceName, result.ServiceNamespace, strconv.Itoa(result.PID), result.Function, value)
}

func (m *Manager) reportInvocationsLocked(cookie uint64, pid int, function string, link io.Closer) {
	counter, ok := link.(interface{ Invocations() (uint64, error) })
	if !ok {
		return
	}
	service := m.targets[pid].service
	if service == nil {
		snapshot := svc.Attrs{UID: m.services[pid].uid}
		service = func() svc.Attrs { return snapshot }
	}
	m.metrics.DynamicProbeInvocations(cookie, &imetrics.DynamicProbeCounter{PID: pid, Function: function, Read: counter.Invocations, Service: service})
}
