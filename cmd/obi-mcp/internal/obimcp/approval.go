// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	approvalRequest  = "approval"
	approvalField    = "decision"
	approvalKeep     = "Leave the service as it is"
	approvalNext     = "Show me the rest of this change"
	approvalLifetime = 15 * time.Minute

	// Claude Code shows only this many lines of a form, and cuts each one at the width of the terminal.
	approvalPageLines = 4
	approvalLineWidth = 74
	maxApprovalPages  = 4

	noApprovalClient = "this MCP client cannot ask a person for approval, so the agent cannot make actions live here. Nothing was changed. " +
		"Tell the user what the preview would change, and that they can make it live themselves in the web interface, " +
		"which they start with the same flags and -ui 127.0.0.1:8088, or use a client that supports MCP elicitation forms"
)

// approvalForm is what the person sees. They can only choose accept on the last page.
type approvalForm struct {
	pages  []string
	counts string
	accept string
}

// pendingAction is exactly what the person was shown, so that nothing else can go live with their answer.
type pendingAction struct {
	form     approvalForm
	ruleID   string
	ttl      time.Duration
	targets  []actionTarget
	deadline time.Time
	// unavailable are the OBI instances that did not answer, where the action might also have been previewed.
	unavailable []OBIError
}

// approvals keeps the actions that wait for a person. The key goes to the client and never to the agent.
type approvals struct {
	mu      sync.Mutex
	pending map[string]pendingAction
}

func (a *approvals) add(action pendingAction) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(a.pending, func(_ string, old pendingAction) bool { return now.After(old.deadline) })
	if a.pending == nil {
		a.pending = map[string]pendingAction{}
	}
	key := rand.Text()
	action.deadline = now.Add(approvalLifetime)
	a.pending[key] = action
	return key
}

// take removes the action, so that one answer cannot be used twice.
func (a *approvals) take(key string) (pendingAction, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	action, ok := a.pending[key]
	delete(a.pending, key)
	return action, ok && time.Now().Before(action.deadline)
}

func canAskPerson(request *mcp.CallToolRequest) bool {
	capabilities := request.ClientCapabilities()
	if capabilities == nil || capabilities.Elicitation == nil {
		return false
	}
	// Clients that support forms from before there were other modes declare neither.
	return capabilities.Elicitation.Form != nil || capabilities.Elicitation.URL == nil
}

// askPerson makes the client show the next page of the form and then repeat the tool call with the answer.
func (a *approvals) askPerson(pending pendingAction) *mcp.CallToolResult {
	form := pending.form
	return &mcp.CallToolResult{
		RequestState: a.add(pending),
		InputRequests: mcp.InputRequestMap{approvalRequest: &mcp.ElicitParams{
			Message: form.pages[0],
			RequestedSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					approvalField: map[string]any{
						"type": "string", "title": "Your decision", "description": form.counts,
						"enum": []string{approvalKeep, form.confirm()},
					},
				},
				"required": []string{approvalField},
			},
		}},
	}
}

func (f approvalForm) confirm() string {
	if len(f.pages) > 1 {
		return approvalNext
	}
	return f.accept
}

// check accepts only the explicit choice, because clients can accept forms without showing them.
func (f approvalForm) check(responses mcp.InputResponseMap) error {
	answer, ok := responses[approvalRequest].(*mcp.ElicitResult)
	switch {
	case ok && answer.Action == "accept" && answer.Content[approvalField] == f.confirm():
		return nil
	case ok && (answer.Action == "decline" || answer.Content[approvalField] == approvalKeep):
		return errors.New("the person did not approve this change, or the client declined without asking them. Nothing was changed. Do not try again unless the user asks for it")
	default:
		return errors.New("nobody answered the approval form, so nothing was changed. Tell the user, and call apply_action again only when they are ready to answer. " +
			"If nobody can answer forms here, they can make the preview live in the web interface of obi-mcp")
	}
}

func newApprovalForm(previews []obiResult[ruleState], ttl time.Duration, parameters map[string]string) (approvalForm, error) {
	live := false
	var calls, matched uint64
	var processes int
	services := map[string]bool{}
	for i := range previews {
		live = live || !previews[i].value.Actions[0].DryRun
		for _, result := range previews[i].value.ActionResults {
			calls += result.Calls
			matched += result.Matched
			processes++
			if result.ServiceName != "" {
				services[result.ServiceName] = true
			}
		}
	}
	selector, err := describeSelector(previews[0].value.Service)
	if err != nil {
		return approvalForm{}, err
	}

	lines := slices.Concat(
		wrap("What: "+describeAction(&previews[0].value.Actions[0], parameters)+"."),
		wrap(fmt.Sprintf("Where: %s (processes now: %d), and later ones with %s.", joinNames(services, "unnamed service"), processes, selector)),
	)
	var form approvalForm
	for page := range slices.Chunk(lines, approvalPageLines) {
		form.pages = append(form.pages, strings.Join(page, "\n"))
	}
	if len(form.pages) > maxApprovalPages {
		return approvalForm{}, errors.New("this action is too long to show to a person in full; preview a shorter one")
	}

	minutes := int(ttl.Minutes())
	form.counts = fmt.Sprintf("In the preview, %d of %d calls would change.", matched, calls)
	form.accept = fmt.Sprintf("Make this change live for %d minutes", minutes)
	if live {
		form.counts = fmt.Sprintf("Already live: %d of %d calls were changed.", matched, calls)
		form.accept = fmt.Sprintf("Keep this change live for %d more minutes", minutes)
	}
	return form, nil
}

// wrap breaks lines between words where it can, and never makes one that a client would cut.
func wrap(text string) []string {
	var lines []string
	line, width := "", 0
	for _, word := range strings.SplitAfter(text, " ") {
		if wordWidth := displayWidth(strings.TrimSuffix(word, " ")); width+wordWidth > approvalLineWidth && width > 0 {
			lines = append(lines, strings.TrimSuffix(line, " "))
			line, width = "", 0
		}
		for _, r := range word {
			if width+runeWidth(r) > approvalLineWidth && r != ' ' {
				lines = append(lines, line)
				line, width = "", 0
			}
			line += string(r)
			width += runeWidth(r)
		}
	}
	return append(lines, strings.TrimSuffix(line, " "))
}

func displayWidth(text string) int {
	width := 0
	for _, r := range text {
		width += runeWidth(r)
	}
	return width
}

// runeWidth assumes that every character outside ASCII takes two columns, as the widest ones do.
func runeWidth(r rune) int {
	if r > unicode.MaxASCII {
		return 2
	}
	return 1
}

func describeAction(action *Action, parameters map[string]string) string {
	name := func(argument string) string {
		if parameter := parameters[argument]; parameter != "" {
			return printable(parameter) + " (" + printable(argument) + ")"
		}
		return printable(argument)
	}
	value := func(value string) string {
		if argumentPattern.MatchString(value) {
			return "the value of " + name(value)
		}
		return fmt.Sprintf("%q", value)
	}

	when := "for every call"
	if len(action.When) != 0 {
		conditions := make([]string, 0, len(action.When))
		for _, condition := range action.When {
			operator := "equals"
			if condition.Op != "" {
				operator = strings.ReplaceAll(printable(condition.Op), "_", " ")
			}
			conditions = append(conditions, fmt.Sprintf("%s %s %q", name(condition.Arg), operator, condition.Value))
		}
		when = "when " + strings.Join(conditions, " and ")
	}

	function := printable(action.Function)
	switch {
	case action.Skip == nil:
		arguments := make([]string, 0, len(action.SetArgs))
		for _, argument := range slices.Sorted(maps.Keys(action.SetArgs)) {
			arguments = append(arguments, name(argument)+" set to "+value(action.SetArgs[argument]))
		}
		return fmt.Sprintf("%s, %s runs with %s", when, function, strings.Join(arguments, " and "))
	case action.Skip.Error != "":
		return fmt.Sprintf("%s, %s does not run and fails with the error %q", when, function, action.Skip.Error)
	case len(action.Skip.Returns) == 0:
		return fmt.Sprintf("%s, %s does not run", when, function)
	default:
		returns := make([]string, 0, len(action.Skip.Returns))
		for _, result := range action.Skip.Returns {
			returns = append(returns, value(result))
		}
		return fmt.Sprintf("%s, %s does not run and returns %s", when, function, strings.Join(returns, ", "))
	}
}

func describeSelector(service json.RawMessage) (string, error) {
	var selectors []map[string]any
	if err := json.Unmarshal(service, &selectors); err != nil {
		return "", fmt.Errorf("reading the service of the preview: %w", err)
	}
	alternatives := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		fields := make([]string, 0, len(selector))
		for _, field := range slices.Sorted(maps.Keys(selector)) {
			fields = append(fields, printable(fmt.Sprintf("%s=%v", field, selector[field])))
		}
		alternatives = append(alternatives, strings.Join(fields, " and "))
	}
	return strings.Join(alternatives, ", or "), nil
}

func joinNames(names map[string]bool, fallback string) string {
	if len(names) == 0 {
		return fallback
	}
	return printable(strings.Join(slices.Sorted(maps.Keys(names)), ", "))
}

// printable keeps names from an observed process from adding lines or hidden characters to the message.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, text)
}
