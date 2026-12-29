// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package config // import "go.opentelemetry.io/obi/pkg/config"

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	DynamicActionDefaultTTL    = time.Hour
	DynamicActionMaxConditions = 4
	DynamicActionMaxStringSize = 64
	// DynamicActionZero is the value that sets any type to its Go zero value.
	DynamicActionZero = "zero"
)

type DynamicActionOperator string

const (
	DynamicActionEquals      DynamicActionOperator = "equals"
	DynamicActionNotEquals   DynamicActionOperator = "not_equals"
	DynamicActionGreaterThan DynamicActionOperator = "greater_than"
	DynamicActionLessThan    DynamicActionOperator = "less_than"
)

// DynamicActionSpec changes how one function of a running process executes.
// Arguments are named arg0, arg1, ... like the attributes of a function span.
type DynamicActionSpec struct {
	Name string `yaml:"name"`

	// Function is an exact symbol name. Globs are rejected because every matched
	// function would change behavior.
	Function string `yaml:"function"`

	// When restricts the action to calls whose arguments satisfy every condition.
	When []DynamicActionCondition `yaml:"when,omitempty"`

	// SetArgs replaces arguments before the function runs.
	SetArgs map[string]string `yaml:"set_args,omitempty"`

	// Skip returns to the caller without running the function.
	Skip *DynamicActionSkip `yaml:"skip,omitempty"`

	// DryRun counts the calls that would be changed without changing them.
	DryRun bool `yaml:"dry_run,omitempty"`

	// TTL is how long the action stays active after the rule is applied.
	TTL time.Duration `yaml:"ttl,omitempty"`
}

type DynamicActionCondition struct {
	Arg   string                `yaml:"arg"`
	Op    DynamicActionOperator `yaml:"op,omitempty"`
	Value string                `yaml:"value"`
}

type DynamicActionSkip struct {
	// Returns has one entry for each result of the function: a constant, the name
	// of an argument to return unchanged, or "zero".
	Returns []string `yaml:"returns,omitempty"`

	// Error makes the function fail with this message instead of returning. Only
	// languages with exceptions support it.
	Error string `yaml:"error,omitempty"`
}

var dynamicActionArg = regexp.MustCompile(`^arg\d+$`)

// Changing these packages can break the scheduler, the allocator or locks.
var dynamicActionProtectedPackages = []string{"runtime.", "runtime/", "internal/", "sync.", "sync/", "syscall."}

func IsDynamicActionArg(name string) bool { return dynamicActionArg.MatchString(name) }

func CheckDynamicActionFunction(function string) error {
	for _, prefix := range dynamicActionProtectedPackages {
		if strings.HasPrefix(function, prefix) {
			return fmt.Errorf("function %q belongs to a protected package", function)
		}
	}
	return nil
}

func (o DynamicActionOperator) OrDefault() DynamicActionOperator {
	if o == "" {
		return DynamicActionEquals
	}
	return o
}

func (a *DynamicActionSpec) EffectiveTTL() time.Duration {
	if a.TTL == 0 {
		return DynamicActionDefaultTTL
	}
	return a.TTL
}

func (a *DynamicActionSpec) Validate() error {
	if a.Name == "" {
		return errors.New("name is required")
	}
	if a.Function == "" {
		return errors.New("function is required")
	}
	if err := CheckDynamicActionFunction(a.Function); err != nil {
		return err
	}
	if (a.Skip == nil) == (len(a.SetArgs) == 0) {
		return errors.New("exactly one of skip and set_args is required")
	}
	if a.Skip != nil && a.Skip.Error != "" && len(a.Skip.Returns) != 0 {
		return errors.New("skip: returns and error are mutually exclusive")
	}
	if a.TTL < 0 {
		return errors.New("ttl must not be negative")
	}
	for name := range a.SetArgs {
		if !IsDynamicActionArg(name) {
			return fmt.Errorf("set_args: invalid argument name %q", name)
		}
	}
	if len(a.When) > DynamicActionMaxConditions {
		return fmt.Errorf("when supports at most %d conditions", DynamicActionMaxConditions)
	}
	for i := range a.When {
		if err := a.When[i].validate(); err != nil {
			return fmt.Errorf("when[%d]: %w", i, err)
		}
	}
	return nil
}

func (c *DynamicActionCondition) validate() error {
	if !IsDynamicActionArg(c.Arg) {
		return fmt.Errorf("invalid argument name %q", c.Arg)
	}
	switch c.Op.OrDefault() {
	case DynamicActionEquals, DynamicActionNotEquals, DynamicActionGreaterThan, DynamicActionLessThan:
		return nil
	}
	return fmt.Errorf("unknown operator %q", c.Op)
}

type DynamicValueKind string

const (
	DynamicValueBool   DynamicValueKind = "bool"
	DynamicValueInt    DynamicValueKind = "int"
	DynamicValueUint   DynamicValueKind = "uint"
	DynamicValueString DynamicValueKind = "string"
	// DynamicValueFloat is a floating-point type that actions neither read nor write.
	DynamicValueFloat DynamicValueKind = "float"
	// DynamicValueDecimal is a number that can have a fraction.
	DynamicValueDecimal DynamicValueKind = "decimal"
	// DynamicValueAny takes its type from each call. A constant is JSON, or a string
	// when it is not valid JSON.
	DynamicValueAny DynamicValueKind = "any"
	// DynamicValueNilable is a type that an action can only set to nil.
	DynamicValueNilable DynamicValueKind = "nilable"
	// DynamicValueOpaque is a type that actions neither read nor write.
	DynamicValueOpaque DynamicValueKind = "opaque"
)

// DynamicFunctionValue is one argument or result of a function.
type DynamicFunctionValue struct {
	// Name is how rules and captured values refer to it, such as arg0.
	Name string `json:"name"`
	// Parameter is its name in the source code, when it has one.
	Parameter string           `json:"parameter,omitempty"`
	Type      string           `json:"type"`
	Kind      DynamicValueKind `json:"kind"`
	Bits      int              `json:"bits"`
}

// DynamicSymbolDetails describes functions whose symbols do not tell who wrote them.
type DynamicSymbolDetails struct {
	// Names are readable forms of mangled symbols.
	Names map[string]string
	// Own are the functions of the application itself, without its libraries. It is nil when
	// that is unknown.
	Own []string
	// Stripped tells that functions have addresses instead of names. All of them count as the
	// application's then, because only names or debug information tell libraries apart.
	Stripped bool
}

type DynamicFunctionSignature struct {
	// Source is the file and line of the declaration, when the executable has debug information.
	Source  string                 `json:"source,omitempty"`
	Args    []DynamicFunctionValue `json:"args"`
	Results []DynamicFunctionValue `json:"results"`
	// CanFail reports whether skip.error works.
	CanFail bool `json:"can_fail"`
	// LiveError explains why actions on the function only work as dry runs. It is
	// empty when they can go live.
	LiveError string `json:"live_error,omitempty"`
	// ActionError explains why actions cannot target the function. It is empty when they can.
	ActionError string `json:"action_error,omitempty"`
}

// DynamicCodeAddress is a place in the code of a process.
type DynamicCodeAddress struct {
	// File is the base name of the executable or library.
	File string
	// Address is the virtual address in the ELF file, whichever address it is mapped to.
	Address uint64
}
