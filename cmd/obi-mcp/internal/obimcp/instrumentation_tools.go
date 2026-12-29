// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gobwas/glob"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	rulePrefix = "mcp-"

	maxConcurrentQueries = 32

	defaultFunctionLimit = 50
	maxFunctionLimit     = 500
	maxFunctionsPerRule  = 10

	defaultTTLMinutes = 15
	maxTTLMinutes     = 60
)

var ruleNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// OBIError reports an OBI instance that could not answer, without hiding the others.
type OBIError struct {
	OBI   string `json:"obi"`
	Error string `json:"error"`
}

type obiResult[T any] struct {
	client *obiClient
	value  T
	err    error
}

// queryAll asks every OBI instance, because each one only knows the processes on its own node.
func queryAll[T any](clients []*obiClient, query func(*obiClient) (T, error)) []obiResult[T] {
	results := make([]obiResult[T], len(clients))
	slots := make(chan struct{}, maxConcurrentQueries)
	var group sync.WaitGroup
	for i, client := range clients {
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			value, err := query(client)
			results[i] = obiResult[T]{client: client, value: value, err: err}
		})
	}
	group.Wait()
	return results
}

// splitErrors fails only when no instance answered.
func splitErrors[T any](results []obiResult[T]) ([]obiResult[T], []OBIError, error) {
	var succeeded []obiResult[T]
	var failed []OBIError
	var joined error
	for _, result := range results {
		if result.err != nil {
			failed = append(failed, OBIError{OBI: result.client.name, Error: result.err.Error()})
			joined = errors.Join(joined, fmt.Errorf("OBI %s: %w", result.client.name, result.err))
			continue
		}
		succeeded = append(succeeded, result)
	}
	if len(succeeded) == 0 {
		return nil, failed, joined
	}
	return succeeded, failed, nil
}

func queryOBI[T any](ctx context.Context, source obiSource, query func(*obiClient) (T, error)) ([]obiResult[T], []OBIError, error) {
	clients, unavailable, err := source.clients(ctx)
	if err != nil {
		return nil, nil, err
	}
	results, failed, err := splitErrors(queryAll(clients, query))
	return results, slices.Concat(unavailable, failed), err
}

func (s *service) addInstrumentationTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_services",
		Description: "List the processes that OBI can instrument, with their language, service name and executable. By default only processes that OBI is attached to are listed. OBI can take a while to attach after it starts, and probes on a process that is not ready stay pending.",
		Annotations: readOnly("List services"),
	}, s.listServices)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "find_functions",
		Description: "Search the functions of a running service that can be instrumented. Does not attach anything, except that OBI loads a small agent into a Python, Ruby or .NET process to list its functions, when it is allowed to. If only functions of the interpreter or runtime itself are listed, such as PyEval_EvalCode, then OBI runs without dynamic_instrumentation.interpreter_agents. C++ and Rust names are mangled, so search for a part of the name.",
		Annotations: readOnly("Find functions"),
	}, s.findFunctions)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "instrument",
		Description: "Add a span around every call of the given functions in the running service, without a restart. The spans carry the function's name, go to OBI's trace exporter, and stop when the rule expires.",
		Annotations: &mcp.ToolAnnotations{Title: "Instrument functions", DestructiveHint: new(false), OpenWorldHint: new(false)},
	}, s.instrument)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_instrumentation",
		Description: "List the dynamic instrumentation rules with the state of each probe and action: attached, pending or error. For actions it also counts the calls and how many matched. Includes rules that others created.",
		Annotations: readOnly("List instrumentation"),
	}, s.listInstrumentation)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "remove_instrumentation",
		Description: "Remove the spans or the action of a rule that this server created. A changed function runs normally again from the next call. Rules from OBI's configuration or other clients cannot be removed here.",
		Annotations: &mcp.ToolAnnotations{Title: "Remove instrumentation", DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
	}, s.removeInstrumentation)
}

type listServicesInput struct {
	Service        *Selector `json:"service,omitempty" jsonschema:"limit the list to matching processes; all of its fields must match"`
	IncludeUnready bool      `json:"include_unready,omitempty" jsonschema:"also list processes that OBI has not attached to; implied by service"`
}

// ServiceProcess is a process that OBI discovered.
type ServiceProcess struct {
	OBI              string `json:"obi" jsonschema:"OBI instance that observes the process"`
	PID              int    `json:"pid"`
	ServiceName      string `json:"service_name"`
	ServiceNamespace string `json:"service_namespace,omitempty"`
	Language         string `json:"language,omitempty"`
	Executable       string `json:"executable,omitempty"`
	Ready            bool   `json:"ready" jsonschema:"whether probes can attach now"`

	Metadata map[string]string `json:"metadata,omitempty" jsonschema:"values for the service selector fields of the same name; open_ports can include temporary client ports, usually 32768 and up, so select by a lower one"`
}

type listServicesOutput struct {
	Services  []ServiceProcess `json:"services"`
	Unready   int              `json:"unready_processes_not_listed,omitempty"`
	OBIErrors []OBIError       `json:"obi_errors,omitempty"`
}

func (s *service) listServices(ctx context.Context, _ *mcp.CallToolRequest, input listServicesInput) (*mcp.CallToolResult, listServicesOutput, error) {
	results, failed, err := queryOBI(ctx, s.obi, func(client *obiClient) ([]processInfo, error) {
		return client.processes(ctx, input.Service)
	})
	output := listServicesOutput{Services: []ServiceProcess{}, OBIErrors: failed}
	if err != nil {
		return nil, output, err
	}
	listUnready := input.IncludeUnready || input.Service != nil && !input.Service.empty()
	for _, result := range results {
		for _, process := range result.value {
			kernelThread := process.Executable == "" && !process.Ready
			if kernelThread {
				continue
			}
			if !process.Ready && !listUnready {
				output.Unready++
				continue
			}
			output.Services = append(output.Services, ServiceProcess{
				OBI: result.client.name, PID: process.PID, ServiceName: process.ServiceName,
				ServiceNamespace: process.ServiceNamespace, Language: process.Language,
				Executable: process.Executable, Ready: process.Ready, Metadata: process.Metadata,
			})
		}
	}
	return nil, output, nil
}

type findFunctionsInput struct {
	Service Selector `json:"service" jsonschema:"process to search; all of its fields must match"`
	Query   string   `json:"query,omitempty" jsonschema:"case-insensitive text that the name contains, or a glob over the whole name such as *Handler*"`
	Scope   string   `json:"scope,omitempty" jsonschema:"application (default), dependency, runtime or all. Go functions outside package main, including your own packages, count as dependency"`
	Limit   int      `json:"limit,omitempty" jsonschema:"most names to return; 50 by default and at most 500"`
}

// FunctionMatch is a function name and the processes that contain it.
type FunctionMatch struct {
	Function string `json:"function"`
	Name     string `json:"name,omitempty" jsonschema:"readable form of a mangled C++ or Rust name; other tools need function"`
	Scope    string `json:"scope"`
	PIDs     []int  `json:"pids"`
}

type findFunctionsOutput struct {
	Functions     []FunctionMatch `json:"functions"`
	Matched       int             `json:"matched"`
	Truncated     bool            `json:"truncated,omitempty"`
	OtherScopes   map[string]int  `json:"matches_in_other_scopes,omitempty"`
	ProcessErrors []string        `json:"process_errors,omitempty"`
	OBIErrors     []OBIError      `json:"obi_errors,omitempty"`
}

func (s *service) findFunctions(ctx context.Context, _ *mcp.CallToolRequest, input findFunctionsInput) (*mcp.CallToolResult, findFunctionsOutput, error) {
	var output findFunctionsOutput
	scope := cmp.Or(input.Scope, scopeApplication)
	if !slices.Contains([]string{scopeApplication, scopeDependency, scopeRuntime, scopeAll}, scope) {
		return nil, output, fmt.Errorf("unknown scope %q", scope)
	}
	matches, err := functionMatcher(input.Query)
	if err != nil {
		return nil, output, err
	}
	results, failed, err := s.matchingProcesses(ctx, input.Service)
	if err != nil {
		return nil, output, err
	}
	output.OBIErrors = failed
	found := map[string]*FunctionMatch{}
	for _, result := range results {
		for i := range result.value {
			process := &result.value[i]
			if process.Error != "" {
				output.ProcessErrors = append(output.ProcessErrors, fmt.Sprintf("pid %d: %s", process.PID, process.Error))
				continue
			}
			collectFunctions(process, matches, found)
		}
	}
	output.Functions = []FunctionMatch{}
	output.OtherScopes = map[string]int{}
	limit := boundedDefault(input.Limit, defaultFunctionLimit, maxFunctionLimit)
	for _, name := range slices.Sorted(maps.Keys(found)) {
		match := found[name]
		if scope != scopeAll && match.Scope != scope {
			output.OtherScopes[match.Scope]++
			continue
		}
		output.Matched++
		if len(output.Functions) < limit {
			output.Functions = append(output.Functions, *match)
		}
	}
	output.Truncated = output.Matched > len(output.Functions)
	return nil, output, nil
}

func collectFunctions(process *processSymbols, matches func(string) bool, found map[string]*FunctionMatch) {
	language := inferLanguage(process)
	own := make(map[string]bool, len(process.OwnSymbols))
	for _, symbol := range process.OwnSymbols {
		own[symbol] = true
	}
	for _, symbol := range process.Symbols {
		name := process.Names[symbol]
		if !matches(symbol) && (name == "" || !matches(name)) {
			continue
		}
		match := found[symbol]
		if match == nil {
			match = &FunctionMatch{Function: symbol, Name: name, Scope: functionScope(language, symbol)}
			switch {
			case own[symbol]:
				match.Scope = scopeApplication
			case process.OwnSymbols != nil && match.Scope == scopeApplication:
				match.Scope = scopeDependency
			}
			found[symbol] = match
		}
		match.PIDs = append(match.PIDs, process.PID)
	}
}

func functionMatcher(query string) (func(string) bool, error) {
	if strings.ContainsAny(query, "*?{") {
		pattern, err := glob.Compile(strings.ToLower(query))
		if err != nil {
			return nil, fmt.Errorf("query: %w", err)
		}
		return func(symbol string) bool { return pattern.Match(strings.ToLower(symbol)) }, nil
	}
	query = strings.ToLower(query)
	return func(symbol string) bool { return strings.Contains(strings.ToLower(symbol), query) }, nil
}

// matchingProcesses keeps only the OBI instances that observe the selected processes.
func (s *service) matchingProcesses(ctx context.Context, selector Selector) ([]obiResult[[]processSymbols], []OBIError, error) {
	if selector.empty() {
		return nil, nil, errors.New("service needs at least one field")
	}
	results, failed, err := queryOBI(ctx, s.obi, func(client *obiClient) ([]processSymbols, error) {
		return client.symbols(ctx, selector)
	})
	if err != nil {
		return nil, nil, err
	}
	results = slices.DeleteFunc(results, func(result obiResult[[]processSymbols]) bool { return len(result.value) == 0 })
	if len(results) == 0 {
		return nil, nil, errors.New("no discovered process matches the service selector; check list_services")
	}
	return results, failed, nil
}

type instrumentInput struct {
	Service    Selector `json:"service" jsonschema:"processes to instrument; all of its fields must match"`
	Functions  []string `json:"functions" jsonschema:"exact names from find_functions; 1 to 10"`
	Name       string   `json:"name" jsonschema:"short purpose in lower case letters, digits and dashes, such as slow-checkout"`
	TTLMinutes int      `json:"ttl_minutes,omitempty" jsonschema:"minutes until the spans stop on their own; 15 by default and at most 60"`
}

// RuleInstance is the state of one rule on one OBI instance.
type RuleInstance struct {
	OBI       string  `json:"obi"`
	RuleID    string  `json:"rule_id"`
	Origin    string  `json:"origin,omitempty"`
	Removable bool    `json:"removable" jsonschema:"whether remove_instrumentation accepts this rule"`
	ExpiresAt string  `json:"expires_at,omitempty"`
	Probes    []Probe `json:"probes"`

	Actions       []Action       `json:"actions,omitempty"`
	ActionResults []ActionResult `json:"action_results,omitempty"`
}

type instrumentOutput struct {
	RuleID      string         `json:"rule_id"`
	ActiveSince string         `json:"active_since" jsonschema:"pass it as started_after to see only traces from after this change"`
	Rules       []RuleInstance `json:"rules"`
	NextStep    string         `json:"next_step"`
	OBIErrors   []OBIError     `json:"obi_errors,omitempty"`
}

func activeSince() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *service) instrument(ctx context.Context, _ *mcp.CallToolRequest, input instrumentInput) (*mcp.CallToolResult, instrumentOutput, error) {
	var output instrumentOutput
	if err := input.validate(); err != nil {
		return nil, output, err
	}
	results, failed, err := s.matchingProcesses(ctx, input.Service)
	if err != nil {
		return nil, output, err
	}
	if err := checkFunctionsExist(results, input.Functions); err != nil {
		return nil, output, err
	}
	rule := ruleRequest{Service: []Selector{input.Service}}
	for _, function := range input.Functions {
		rule.Spans = append(rule.Spans, spanRule{Name: function, On: spanTarget{FunctionSpan: function}})
	}
	output.RuleID = newRuleID(input.Name)
	ttl := time.Duration(boundedDefault(input.TTLMinutes, defaultTTLMinutes, maxTTLMinutes)) * time.Minute

	clients := make([]*obiClient, 0, len(results))
	for _, result := range results {
		clients = append(clients, result.client)
	}
	applied, applyFailed, err := splitErrors(queryAll(clients, func(client *obiClient) (ruleState, error) {
		return applyExpiringRule(ctx, client, output.RuleID, rule, ttl)
	}))
	if err != nil {
		return nil, output, err
	}
	output.ActiveSince = activeSince()
	output.OBIErrors = slices.Concat(failed, applyFailed)
	for _, result := range applied {
		output.Rules = append(output.Rules, ruleInstance(result.client, &result.value))
	}
	output.NextStep = nextStep(output.Rules)
	return nil, output, nil
}

func (i *instrumentInput) validate() error {
	if err := validateRule(i.Name, i.TTLMinutes); err != nil {
		return err
	}
	if len(i.Functions) == 0 || len(i.Functions) > maxFunctionsPerRule {
		return fmt.Errorf("functions must list 1 to %d names", maxFunctionsPerRule)
	}
	if len(slices.Compact(slices.Sorted(slices.Values(i.Functions)))) != len(i.Functions) {
		return errors.New("functions contains duplicates")
	}
	return nil
}

func validateRule(name string, ttlMinutes int) error {
	if !ruleNamePattern.MatchString(name) {
		return errors.New("name must be 1 to 40 lower case letters, digits or dashes")
	}
	if ttlMinutes < 0 || ttlMinutes > maxTTLMinutes {
		return fmt.Errorf("ttl_minutes must be at most %d", maxTTLMinutes)
	}
	return nil
}

// checkFunctionsExist also keeps globs out, which could attach far more probes than intended.
func checkFunctionsExist(results []obiResult[[]processSymbols], functions []string) error {
	known := map[string]bool{}
	var unreadable error
	for _, result := range results {
		for i := range result.value {
			if process := &result.value[i]; process.Error != "" {
				unreadable = errors.Join(unreadable, fmt.Errorf("PID %d: %s", process.PID, process.Error))
			}
			for _, symbol := range result.value[i].Symbols {
				known[symbol] = true
			}
		}
	}
	unknown := slices.DeleteFunc(slices.Clone(functions), func(function string) bool { return known[function] })
	if len(unknown) != 0 {
		return errors.Join(fmt.Errorf("the selected processes have no functions named %q; use exact names from find_functions", unknown), unreadable)
	}
	return nil
}

// applyExpiringRule refuses OBI versions that ignore the ttl, so a lost session cannot leave probes behind.
func applyExpiringRule(ctx context.Context, client *obiClient, id string, rule ruleRequest, ttl time.Duration) (ruleState, error) {
	state, err := client.applyRule(ctx, id, rule, ttl)
	if err != nil {
		// The request may have been applied before it failed, for example on a timeout.
		return state, errors.Join(err, deleteDetached(ctx, client, id))
	}
	if state.ExpiresAt == "" {
		return state, errors.Join(errors.New("this OBI version does not support expiring rules"), deleteDetached(ctx, client, id))
	}
	if err := probesFailure(state.Probes); err != nil {
		return state, errors.Join(err, deleteDetached(ctx, client, id))
	}
	return state, nil
}

// probesFailure returns the reasons when no probe can attach.
func probesFailure(probes []Probe) error {
	var joined error
	for _, probe := range probes {
		if probe.Status != "error" {
			return nil
		}
		joined = errors.Join(joined, fmt.Errorf("PID %d: %s: %s", probe.PID, probe.Function, probe.Error))
	}
	return joined
}

func deleteDetached(ctx context.Context, client *obiClient, id string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancel()
	if err := client.deleteRule(ctx, id); err != nil {
		return fmt.Errorf("rule %s may still be active: %w", id, err)
	}
	return nil
}

func newRuleID(name string) string {
	const suffixBytes = 4
	suffix := make([]byte, suffixBytes)
	_, _ = rand.Read(suffix)
	return rulePrefix + name + "-" + hex.EncodeToString(suffix)
}

func nextStep(rules []RuleInstance) string {
	pending, failed := false, false
	for _, rule := range rules {
		for _, probe := range rule.Probes {
			pending = pending || probe.Status == "pending"
			failed = failed || probe.Status == "error"
		}
	}
	switch {
	case failed:
		return "Some probes failed. Read their errors; the others stay active."
	case pending:
		return "Some probes are still loading. Poll list_instrumentation until they are attached."
	default:
		return "All probes are attached. Calls from now on produce spans: call analyze_functions with started_after set to active_since, and wait_for_traces."
	}
}

func ruleInstance(client *obiClient, rule *ruleState) RuleInstance {
	return RuleInstance{
		OBI: client.name, RuleID: rule.ID, Origin: rule.Origin, Removable: strings.HasPrefix(rule.ID, rulePrefix),
		ExpiresAt: rule.ExpiresAt, Probes: rule.Probes, Actions: rule.Actions, ActionResults: rule.ActionResults,
	}
}

type listInstrumentationInput struct {
	RuleID string `json:"rule_id,omitempty" jsonschema:"only this rule"`
}

type listInstrumentationOutput struct {
	Rules     []RuleInstance `json:"rules"`
	OBIErrors []OBIError     `json:"obi_errors,omitempty"`
}

func (s *service) listInstrumentation(ctx context.Context, _ *mcp.CallToolRequest, input listInstrumentationInput) (*mcp.CallToolResult, listInstrumentationOutput, error) {
	results, failed, err := queryOBI(ctx, s.obi, func(client *obiClient) ([]ruleState, error) { return client.rules(ctx) })
	output := listInstrumentationOutput{Rules: []RuleInstance{}, OBIErrors: failed}
	if err != nil {
		return nil, output, err
	}
	for _, result := range results {
		for i := range result.value {
			rule := &result.value[i]
			if input.RuleID == "" || rule.ID == input.RuleID {
				output.Rules = append(output.Rules, ruleInstance(result.client, rule))
			}
		}
	}
	return nil, output, nil
}

type removeInstrumentationInput struct {
	RuleID string `json:"rule_id" jsonschema:"ID that instrument or preview_action returned"`
}

type removeInstrumentationOutput struct {
	Removed string `json:"removed"`
}

func (s *service) removeInstrumentation(ctx context.Context, _ *mcp.CallToolRequest, input removeInstrumentationInput) (*mcp.CallToolResult, removeInstrumentationOutput, error) {
	if !strings.HasPrefix(input.RuleID, rulePrefix) {
		return nil, removeInstrumentationOutput{}, fmt.Errorf("only rules that this server created, whose IDs start with %q, can be removed", rulePrefix)
	}
	clients, _, err := s.obi.clients(ctx)
	if err != nil {
		return nil, removeInstrumentationOutput{}, err
	}
	var joined error
	for _, result := range queryAll(clients, func(client *obiClient) (struct{}, error) {
		return struct{}{}, client.deleteRule(ctx, input.RuleID)
	}) {
		if result.err != nil {
			joined = errors.Join(joined, fmt.Errorf("OBI %s: %w", result.client.name, result.err))
		}
	}
	if joined != nil {
		return nil, removeInstrumentationOutput{}, joined
	}
	return nil, removeInstrumentationOutput{Removed: input.RuleID}, nil
}

func boundedDefault(value, fallback, limit int) int {
	if value <= 0 {
		return fallback
	}
	return min(value, limit)
}
