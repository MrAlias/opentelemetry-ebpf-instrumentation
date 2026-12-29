// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
	"go.opentelemetry.io/obi/pkg/internal/gometa"
)

// CheckLiveActions reports why this kernel cannot run actions other than dry runs.
var CheckLiveActions = sync.OnceValue(dynaction.CheckRegisterWrites)

// ResolveLiveSignature describes a function to someone who writes a rule for it.
func (c *SymbolCache) ResolveLiveSignature(pid app.PID, function string) (config.DynamicFunctionSignature, error) {
	path, _, err := resolveExePath(pid)
	if err != nil {
		return config.DynamicFunctionSignature{}, err
	}
	ef, err := elf.Open(path)
	if err != nil {
		return config.DynamicFunctionSignature{}, err
	}
	defer ef.Close()
	var signature config.DynamicFunctionSignature
	if DetectFunctionLang(ef) != FunctionLangGo {
		if signature, err = c.describeNativeFunction(path, ef, function); err != nil {
			return signature, err
		}
	} else if signature = describeFunction(ef, function); signature.ActionError == "" {
		if err := errors.Join(config.CheckDynamicActionFunction(function), requireRegisterABI(path)); err != nil {
			signature.ActionError = err.Error()
		}
	}
	if err := CheckLiveActions(); err != nil {
		signature.LiveError = err.Error()
	}
	return signature, nil
}

func (c *SymbolCache) describeNativeFunction(path string, ef *elf.File, function string) (config.DynamicFunctionSignature, error) {
	signature := config.DynamicFunctionSignature{Args: []config.DynamicFunctionValue{}, Results: []config.DynamicFunctionValue{}}
	symbols, err := c.symbols(path, ef)
	if err != nil {
		return signature, err
	}
	location, ok := symbols[function]
	if !ok {
		return signature, fmt.Errorf("function %q not found", function)
	}
	var native *nativeFunction
	withDebugInfo(path, ef, func(debugInfo *elf.File) { native, err = resolveNativeFunction(debugInfo, function, location) })
	if err != nil {
		signature.ActionError = err.Error()
		return signature, nil
	}
	if native.refusal != nil {
		signature.ActionError = native.refusal.Error()
	}
	signature.Source = native.source
	signature.Args = describeNativeValues(native.args)
	signature.Results = describeNativeValues(native.results)
	nameValues(signature.Args, "arg")
	nameValues(signature.Results, "return")
	return signature, nil
}

func describeNativeValues(values []registerValue) []config.DynamicFunctionValue {
	described := make([]config.DynamicFunctionValue, len(values))
	for i := range values {
		value := &values[i]
		described[i] = config.DynamicFunctionValue{
			Parameter: value.name, Type: value.typeName, Kind: valueKind(value.typ.Kind), Bits: int(8 * value.typ.Size),
		}
		if value.opaque != "" {
			described[i].Kind = config.DynamicValueOpaque
		}
	}
	return described
}

func (pt *ProcessTracer) ResolveLiveSignature(pid app.PID, function string) (config.DynamicFunctionSignature, error) {
	return pt.symbols.ResolveLiveSignature(pid, function)
}

// LiveModule returns an empty string when the executable is not a Go module.
func (*SymbolCache) LiveModule(pid app.PID) string {
	path, _, err := resolveExePath(pid)
	if err != nil {
		return ""
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return ""
	}
	return info.Main.Path
}

func (pt *ProcessTracer) LiveModule(pid app.PID) string { return pt.symbols.LiveModule(pid) }

func describeFunction(ef *elf.File, function string) config.DynamicFunctionSignature {
	declared := declaredSignature(ef, function)
	if _, err := runtimeMethodSignature(ef, function); err == nil && len(declared.Args) > 0 {
		// Rules number the arguments of these methods without the receiver.
		declared.Args = declared.Args[1:]
	}

	registers, err := resolveActionSignature(ef, function)
	if err != nil {
		declared.ActionError = err.Error()
	} else {
		declared.Args = describeRegisters(registers.args, declared.Args)
		declared.Results = describeRegisters(registers.results, declared.Results)
	}
	nameValues(declared.Args, "arg")
	nameValues(declared.Results, "return")
	return declared
}

func nameValues(values []config.DynamicFunctionValue, prefix string) {
	for i := range values {
		values[i].Name = prefix + strconv.Itoa(i)
	}
}

func describeRegisters(registers []registerValue, declared []config.DynamicFunctionValue) []config.DynamicFunctionValue {
	values := make([]config.DynamicFunctionValue, len(registers))
	for i, register := range registers {
		values[i] = config.DynamicFunctionValue{Type: register.typ.Name}
		if len(declared) == len(registers) {
			values[i] = declared[i]
		}
		if values[i].Type == "" {
			values[i].Type = register.typ.Kind.String()
		}
		values[i].Kind = valueKind(register.typ.Kind)
		values[i].Bits = int(8 * register.typ.Size)
	}
	return values
}

func valueKind(kind gometa.Kind) config.DynamicValueKind {
	switch {
	case kind == gometa.Bool:
		return config.DynamicValueBool
	case isSignedInteger(kind):
		return config.DynamicValueInt
	case isInteger(kind):
		return config.DynamicValueUint
	case kind == gometa.String:
		return config.DynamicValueString
	case kind == gometa.Float32, kind == gometa.Float64:
		return config.DynamicValueFloat
	default:
		return config.DynamicValueNilable
	}
}

// declaredSignature reads names and types as they are in the source code. It is empty
// when the executable has no debug information for the function.
func declaredSignature(ef *elf.File, function string) config.DynamicFunctionSignature {
	signature := config.DynamicFunctionSignature{Args: []config.DynamicFunctionValue{}, Results: []config.DynamicFunctionValue{}}
	data, err := ef.DWARF()
	if err != nil {
		return signature
	}
	reader := data.Reader()
	var unit *dwarf.Entry
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			return signature
		}
		if entry.Tag == dwarf.TagCompileUnit {
			unit = entry
			continue
		}
		if entry.Tag == dwarf.TagSubprogram && entry.Val(dwarf.AttrName) == function {
			signature.Source = declarationSource(data, unit, entry)
			if entry.Children {
				readParameters(data, reader, &signature)
			}
			return signature
		}
		if entry.Children {
			reader.SkipChildren()
		}
	}
}

func readParameters(data *dwarf.Data, reader *dwarf.Reader, signature *config.DynamicFunctionSignature) {
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil || entry.Tag == 0 {
			return
		}
		if entry.Tag == dwarf.TagFormalParameter {
			value := declaredValue(data, entry)
			if output, _ := entry.Val(dwarf.AttrVarParam).(bool); output {
				signature.Results = append(signature.Results, value)
			} else {
				signature.Args = append(signature.Args, value)
			}
		}
		if entry.Children {
			reader.SkipChildren()
		}
	}
}

func declaredValue(data *dwarf.Data, entry *dwarf.Entry) config.DynamicFunctionValue {
	value := config.DynamicFunctionValue{Kind: config.DynamicValueOpaque}
	// The compiler names unnamed results ~r0 and blank parameters _.
	if name, _ := entry.Val(dwarf.AttrName).(string); !strings.HasPrefix(name, "~") && name != "_" {
		value.Parameter = name
	}
	offset, ok := entry.Val(dwarf.AttrType).(dwarf.Offset)
	if !ok {
		return value
	}
	typ, err := data.Type(offset)
	if err != nil {
		return value
	}
	value.Type = strings.TrimPrefix(typ.String(), "struct ")
	value.Bits = int(8 * typ.Size())
	return value
}

func declarationSource(data *dwarf.Data, unit, function *dwarf.Entry) string {
	line, hasLine := function.Val(dwarf.AttrDeclLine).(int64)
	index, hasFile := function.Val(dwarf.AttrDeclFile).(int64)
	if unit == nil || !hasLine || !hasFile {
		return ""
	}
	lines, err := data.LineReader(unit)
	if err != nil || lines == nil {
		return ""
	}
	files := lines.Files()
	if index < 0 || int(index) >= len(files) || files[index] == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d", filepath.Base(files[index].Name), line)
}
