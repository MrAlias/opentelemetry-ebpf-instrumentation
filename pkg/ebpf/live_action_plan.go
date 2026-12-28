// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
	"go.opentelemetry.io/obi/pkg/internal/gometa"
)

const wordBits = 64

// registerValue is one argument or result and the integer registers that hold it.
type registerValue struct {
	typ   *gometa.Type
	first int
	words int
}

// actionSignature maps the arguments and results of a function to registers.
// Unlike span capture, which ignores what it cannot read, it is only built when
// every value has a known location: a wrong guess would corrupt the process.
type actionSignature struct {
	args    []registerValue
	results []registerValue
}

func newActionSignature(function *gometa.FuncType, receiver bool, arch gometa.Arch) (*actionSignature, error) {
	first := 0
	if receiver {
		first = 1
	}
	args, err := assignRegisters(function.In, first, arch)
	if err != nil {
		return nil, fmt.Errorf("argument %w", err)
	}
	results, err := assignRegisters(function.Out, 0, arch)
	if err != nil {
		return nil, fmt.Errorf("result %w", err)
	}
	return &actionSignature{args: args, results: results}, nil
}

func assignRegisters(types []*gometa.Type, next int, arch gometa.Arch) ([]registerValue, error) {
	values := make([]registerValue, 0, len(types))
	for i, t := range types {
		words, err := integerRegisters(t)
		if err != nil {
			return nil, fmt.Errorf("%d: %w", i, err)
		}
		if next+words > gometa.IntRegisterCount(arch) {
			return nil, fmt.Errorf("%d is passed on the stack", i)
		}
		values = append(values, registerValue{typ: t, first: next, words: words})
		next += words
	}
	return values, nil
}

// integerRegisters returns 0 for floating-point values, which use registers that
// uprobes cannot access.
func integerRegisters(t *gometa.Type) (int, error) {
	if t == nil {
		return 0, errors.New("unknown type")
	}
	switch {
	case isInteger(t.Kind), t.Kind == gometa.Bool, isPointerShaped(t.Kind):
		return 1, nil
	case t.Kind == gometa.String, t.Kind == gometa.Interface:
		return 2, nil
	case t.Kind == gometa.Slice:
		return 3, nil
	case t.Kind == gometa.Float32, t.Kind == gometa.Float64:
		return 0, nil
	}
	return 0, fmt.Errorf("unsupported type %s", t.Kind)
}

func isInteger(k gometa.Kind) bool { return k >= gometa.Int && k <= gometa.Uintptr }

func isSignedInteger(k gometa.Kind) bool { return k >= gometa.Int && k <= gometa.Int64 }

func isPointerShaped(k gometa.Kind) bool {
	switch k {
	case gometa.Pointer, gometa.UnsafePointer, gometa.Map, gometa.Chan, gometa.Func:
		return true
	}
	return false
}

func (s *actionSignature) arg(name string) (registerValue, error) {
	index, err := strconv.Atoi(strings.TrimPrefix(name, "arg"))
	if err != nil || index >= len(s.args) {
		return registerValue{}, fmt.Errorf("%s does not exist, the function has %d arguments", name, len(s.args))
	}
	return s.args[index], nil
}

// compile translates an action into the registers that BPF compares and writes.
func (s *actionSignature) compile(action *config.DynamicActionSpec) (*dynaction.Definition, error) {
	definition := &dynaction.Definition{}
	if action.DryRun {
		definition.DryRun = 1
	}
	for i := range action.When {
		if err := s.addCondition(definition, &action.When[i]); err != nil {
			return nil, fmt.Errorf("when[%d]: %w", i, err)
		}
	}
	if action.Skip != nil {
		if action.Skip.Error != "" {
			return nil, errors.New("skip.error needs a language with exceptions, use skip.returns")
		}
		return definition, s.addReturns(definition, action.Skip.Returns)
	}
	for _, name := range slices.Sorted(maps.Keys(action.SetArgs)) {
		target, err := s.arg(name)
		if err != nil {
			return nil, fmt.Errorf("set_args: %w", err)
		}
		value := action.SetArgs[name]
		if _, replaced := action.SetArgs[value]; replaced {
			// Go enters a function again after growing its stack or preempting it, so
			// the action must give the same result when applied to its own output.
			return nil, fmt.Errorf("set_args: %s copies %s, which is also replaced", name, value)
		}
		if err := s.addWrite(definition, target, value); err != nil {
			return nil, fmt.Errorf("set_args: %s: %w", name, err)
		}
	}
	return definition, nil
}

func (s *actionSignature) addReturns(definition *dynaction.Definition, returns []string) error {
	if len(returns) != len(s.results) {
		return fmt.Errorf("skip.returns has %d values, the function has %d results", len(returns), len(s.results))
	}
	for i, value := range returns {
		if err := s.addWrite(definition, s.results[i], value); err != nil {
			return fmt.Errorf("skip.returns[%d]: %w", i, err)
		}
	}
	return nil
}

func (s *actionSignature) addCondition(definition *dynaction.Definition, condition *config.DynamicActionCondition) error {
	arg, err := s.arg(condition.Arg)
	if err != nil {
		return err
	}
	operator := condition.Op.OrDefault()
	compiled := &definition.Conditions[definition.ConditionCount]
	compiled.Reg = uint8(arg.first)
	compiled.Op = uint8(actionOperators[operator])

	if arg.typ.Kind == gometa.String {
		if operator != config.DynamicActionEquals && operator != config.DynamicActionNotEquals {
			return fmt.Errorf("%s does not apply to strings", operator)
		}
		if len(condition.Value) > config.DynamicActionMaxStringSize {
			return fmt.Errorf("strings are limited to %d bytes", config.DynamicActionMaxStringSize)
		}
		compiled.IsString = 1
		compiled.LenReg = uint8(arg.first + 1)
		compiled.StringLen = uint8(len(condition.Value))
		packString(compiled.String[:], condition.Value)
		definition.ConditionCount++
		return nil
	}

	if !isInteger(arg.typ.Kind) && arg.typ.Kind != gometa.Bool {
		return fmt.Errorf("conditions on type %s are not supported", arg.typ.Kind)
	}
	compiled.Value, err = parseConstant(arg.typ, condition.Value)
	if err != nil {
		return err
	}
	compiled.Bitshift = uint8(wordBits - 8*arg.typ.Size)
	if isSignedInteger(arg.typ.Kind) {
		compiled.IsSigned = 1
	}
	definition.ConditionCount++
	return nil
}

var actionOperators = map[config.DynamicActionOperator]dynaction.Operator{
	config.DynamicActionEquals:      dynaction.BpfActionOperatorK_actionEquals,
	config.DynamicActionNotEquals:   dynaction.BpfActionOperatorK_actionNotEquals,
	config.DynamicActionGreaterThan: dynaction.BpfActionOperatorK_actionGreaterThan,
	config.DynamicActionLessThan:    dynaction.BpfActionOperatorK_actionLessThan,
}

// packString relies on every supported target being little endian.
func packString(words []uint64, value string) {
	for i := range len(value) {
		words[i/8] |= uint64(value[i]) << (8 * (i % 8))
	}
}

func (s *actionSignature) addWrite(definition *dynaction.Definition, target registerValue, value string) error {
	if target.words == 0 {
		return errors.New("floating-point registers cannot be written")
	}
	if config.IsDynamicActionArg(value) {
		source, err := s.arg(value)
		if err != nil {
			return err
		}
		if !sameType(source.typ, target.typ) {
			return fmt.Errorf("%s has type %s, want %s", value, source.typ.Kind, target.typ.Kind)
		}
		for word := range target.words {
			write := &definition.Writes[definition.WriteCount]
			write.DstReg = uint8(target.first + word)
			write.SrcReg = uint8(source.first + word)
			write.FromReg = 1
			definition.WriteCount++
		}
		return nil
	}

	constant := uint64(0)
	isEmptyString := target.typ.Kind == gometa.String && value == ""
	if value != config.DynamicActionZero && !isEmptyString {
		var err error
		constant, err = parseConstant(target.typ, value)
		if err != nil {
			return err
		}
	}
	for word := range target.words {
		write := &definition.Writes[definition.WriteCount]
		write.DstReg = uint8(target.first + word)
		write.Value = constant
		definition.WriteCount++
	}
	return nil
}

// sameType is limited to types whose values are interchangeable regardless of
// what they point to: DWARF signatures do not retain that.
func sameType(a, b *gometa.Type) bool {
	return a.Kind == b.Kind && a.Size == b.Size && (isInteger(a.Kind) || a.Kind == gometa.Bool || a.Kind == gometa.String)
}

func parseConstant(t *gometa.Type, value string) (uint64, error) {
	bits := int(8 * t.Size)
	switch {
	case t.Kind == gometa.Bool:
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return 0, fmt.Errorf("%q is not a boolean", value)
		}
		if parsed {
			return 1, nil
		}
		return 0, nil
	case isSignedInteger(t.Kind):
		parsed, err := strconv.ParseInt(value, 0, bits)
		if err != nil {
			return 0, fmt.Errorf("%q is not a %d-bit integer", value, bits)
		}
		return uint64(parsed), nil
	case isInteger(t.Kind):
		parsed, err := strconv.ParseUint(value, 0, bits)
		if err != nil {
			return 0, fmt.Errorf("%q is not a %d-bit unsigned integer", value, bits)
		}
		return parsed, nil
	}
	return 0, fmt.Errorf("type %s only accepts %q", t.Kind, config.DynamicActionZero)
}

// resolveActionSignature numbers arguments like function spans do, so a value seen
// as arg0 in a span is arg0 here too.
func resolveActionSignature(ef *elf.File, function string) (*actionSignature, error) {
	arch, err := archForGometa(runtime.GOARCH)
	if err != nil {
		return nil, err
	}
	data, dwarfErr := ef.DWARF()
	if dwarfErr == nil {
		if err := rejectInlinedFunction(data, function); err != nil {
			return nil, err
		}
	}
	if signature, err := runtimeMethodSignature(ef, function); err == nil {
		return newActionSignature(signature, true, arch)
	}
	if strings.Contains(function, "[") {
		return nil, errors.New("generic functions are not supported")
	}
	if dwarfErr != nil {
		return nil, fmt.Errorf("the executable has no signature for this function: %w", dwarfErr)
	}
	signature, err := dwarfFunctionSignature(data, function)
	if err != nil {
		return nil, err
	}
	return newActionSignature(signature, false, arch)
}

// rejectInlinedFunction refuses functions that the compiler may have copied into
// their callers: those calls would not reach the probe. Their DWARF entries also
// omit the results.
func rejectInlinedFunction(data *dwarf.Data, function string) error {
	reader := data.Reader()
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			return err
		}
		if entry.Tag == dwarf.TagCompileUnit {
			continue
		}
		if entry.Tag == dwarf.TagSubprogram && entry.Val(dwarf.AttrName) == function && entry.Val(dwarf.AttrInline) != nil {
			return errors.New("the compiler inlined this function into callers, so an action would miss those calls")
		}
		if entry.Children {
			reader.SkipChildren()
		}
	}
}
