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

// DynamicActionSpec changes how one Go function of a running process executes.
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
	Returns []string `yaml:"returns"`
}

var dynamicActionArg = regexp.MustCompile(`^arg\d+$`)

// Changing these packages can break the scheduler, the allocator or locks.
var dynamicActionProtectedPackages = []string{"runtime.", "runtime/", "internal/", "sync.", "sync/", "syscall."}

func IsDynamicActionArg(name string) bool { return dynamicActionArg.MatchString(name) }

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
	for _, prefix := range dynamicActionProtectedPackages {
		if strings.HasPrefix(a.Function, prefix) {
			return fmt.Errorf("function %q belongs to a protected package", a.Function)
		}
	}
	if (a.Skip == nil) == (len(a.SetArgs) == 0) {
		return errors.New("exactly one of skip and set_args is required")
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
