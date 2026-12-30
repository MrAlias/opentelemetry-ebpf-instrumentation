// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
	"go.opentelemetry.io/obi/pkg/internal/gometa"
)

// DWARF constants that debug/dwarf does not define.
const (
	dwarfLangC89         = 0x01
	dwarfLangC           = 0x02
	dwarfLangCpp         = 0x04
	dwarfLangC99         = 0x0c
	dwarfLangCpp03       = 0x19
	dwarfLangCpp11       = 0x1a
	dwarfLangRust        = 0x1c
	dwarfLangC11         = 0x1d
	dwarfLangCpp14       = 0x21
	dwarfLangCpp17       = 0x2a
	dwarfLangCpp20       = 0x2b
	dwarfLangC17         = 0x2c
	dwarfAttrNoReturn    = dwarf.Attr(0x87)
	dwarfCallNonstandard = 0x03 // DW_CC_nocall
	dwarfPassByValue     = 0x05 // DW_CC_pass_by_value
	dwarfPassByReference = 0x04 // DW_CC_pass_by_reference
	dwarfEncodingBool    = 0x02
	dwarfEncodingFloat   = 0x04
	dwarfEncodingSigned  = 0x05
	dwarfEncodingChar    = 0x06
	dwarfEncodingUint    = 0x07
	dwarfEncodingUchar   = 0x08
	dwarfEncodingUTF     = 0x10
)

const wordBytes = 8

type nativeLanguage uint8

const (
	nativeC nativeLanguage = iota + 1
	nativeCpp
	nativeRust
)

// nativeABI lists the integer registers of a calling convention, as positions in
// the register table of the BPF program.
type nativeABI struct {
	args    []uint8
	results []uint8
	// hiddenResult means that the address of a large result takes the first argument register.
	hiddenResult bool
}

var nativeABIs = map[string]nativeABI{
	"amd64": {args: []uint8{3, 4, 9, 2, 5, 6}, results: []uint8{0, 9}, hiddenResult: true}, // DI SI DX CX R8 R9, AX DX
	"arm64": {args: []uint8{0, 1, 2, 3, 4, 5, 6, 7}, results: []uint8{0, 1}},
}

// nativeFunction is a C, C++, or Rust function as the debug information describes it.
type nativeFunction struct {
	*actionSignature
	source string
	// refusal explains why no action can target the function.
	refusal error
	// changedArguments is set when the registers of the signature are not reliable.
	changedArguments error
	// preservesRegisters means that callers can rely on argument registers that the
	// function does not change.
	preservesRegisters bool
}

type nativeReader struct {
	data     *dwarf.Data
	language nativeLanguage
	abi      nativeABI
}

func resolveNativeFunction(ef *elf.File, function string, location functionLocation) (*nativeFunction, error) {
	info, err := readNativeDebugInfo(ef)
	if err != nil {
		return nil, err
	}
	return info.resolve(function, location)
}

// nativeDebugInfo finds functions in the debug information of an executable.
type nativeDebugInfo struct {
	data *dwarf.Data
	// functions are found by address, because linkage names are optional and several
	// functions can have the same source name.
	functions map[uint64]nativeEntry
	// instances counts the compiled and inlined copies of each declaration.
	instances map[dwarf.Offset]int
}

type nativeEntry struct {
	unit   *dwarf.Entry
	offset dwarf.Offset
}

func readNativeDebugInfo(ef *elf.File) (*nativeDebugInfo, error) {
	data, err := ef.DWARF()
	if err != nil {
		return nil, fmt.Errorf("the executable has no debug information: %w", err)
	}
	info := &nativeDebugInfo{data: data, functions: map[uint64]nativeEntry{}, instances: map[dwarf.Offset]int{}}
	reader := data.Reader()
	var unit *dwarf.Entry
	for {
		entry, err := reader.Next()
		if err != nil {
			return nil, err
		}
		if entry == nil {
			return info, nil
		}
		switch entry.Tag {
		case dwarf.TagCompileUnit:
			unit = entry
		case dwarf.TagSubprogram:
			info.addFunction(unit, entry)
			info.addInstance(entry)
		case dwarf.TagInlinedSubroutine:
			info.addInstance(entry)
		}
	}
}

func (d *nativeDebugInfo) addFunction(unit, entry *dwarf.Entry) {
	for _, address := range startAddresses(d.data, entry) {
		if _, found := d.functions[address]; !found {
			d.functions[address] = nativeEntry{unit: unit, offset: entry.Offset}
		}
	}
}

func (d *nativeDebugInfo) addInstance(entry *dwarf.Entry) {
	if origin, ok := entry.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok {
		d.instances[origin]++
	}
}

func startAddresses(data *dwarf.Data, entry *dwarf.Entry) []uint64 {
	if low, ok := entry.Val(dwarf.AttrLowpc).(uint64); ok {
		return []uint64{low}
	}
	if entry.Val(dwarf.AttrRanges) == nil {
		return nil
	}
	ranges, err := data.Ranges(entry)
	if err != nil {
		return nil
	}
	starts := make([]uint64, len(ranges))
	for i := range ranges {
		starts[i] = ranges[i][0]
	}
	return starts
}

func (d *nativeDebugInfo) resolve(function string, location functionLocation) (*nativeFunction, error) {
	abi, ok := nativeABIs[runtime.GOARCH]
	if !ok {
		return nil, fmt.Errorf("actions do not support %s", runtime.GOARCH)
	}
	found, ok := d.functions[location.address]
	if !ok {
		return nil, errors.New("the executable has no debug information for this function")
	}
	reader := &nativeReader{data: d.data, abi: abi}
	var err error
	if reader.language, err = nativeLanguageOf(found.unit); err != nil {
		return nil, err
	}
	entry, err := reader.entryAt(found.offset)
	if err != nil {
		return nil, err
	}
	chain, err := reader.originChain(entry)
	if err != nil {
		return nil, err
	}
	native := &nativeFunction{changedArguments: changedArguments(chain, function)}
	if native.actionSignature, err = reader.signature(chain); err != nil {
		return nil, err
	}
	for _, declaration := range chain {
		if native.source == "" {
			native.source = declarationSource(d.data, found.unit, declaration)
		}
	}
	native.refusal = d.refuse(native, chain, function)
	producer, _ := found.unit.Val(dwarf.AttrProducer).(string)
	native.preservesRegisters = keepsUnusedRegisters(producer)
	return native, nil
}

func nativeLanguageOf(unit *dwarf.Entry) (nativeLanguage, error) {
	language, _ := unit.Val(dwarf.AttrLanguage).(int64)
	switch language {
	case dwarfLangC89, dwarfLangC, dwarfLangC99, dwarfLangC11, dwarfLangC17:
		return nativeC, nil
	case dwarfLangCpp, dwarfLangCpp03, dwarfLangCpp11, dwarfLangCpp14, dwarfLangCpp17, dwarfLangCpp20:
		return nativeCpp, nil
	case dwarfLangRust:
		return nativeRust, nil
	}
	return 0, fmt.Errorf("actions do not support DWARF language %#x", language)
}

// originChain returns the entry, then the declarations that it completes.
func (r *nativeReader) originChain(entry *dwarf.Entry) ([]*dwarf.Entry, error) {
	const maxLength = 4
	chain := []*dwarf.Entry{entry}
	for len(chain) < maxLength {
		offset, ok := entry.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
		if !ok {
			if offset, ok = entry.Val(dwarf.AttrSpecification).(dwarf.Offset); !ok {
				break
			}
		}
		var err error
		if entry, err = r.entryAt(offset); err != nil {
			return nil, err
		}
		chain = append(chain, entry)
	}
	return chain, nil
}

func (r *nativeReader) entryAt(offset dwarf.Offset) (*dwarf.Entry, error) {
	reader := r.data.Reader()
	reader.Seek(offset)
	entry, err := reader.Next()
	if err == nil && entry == nil {
		err = errors.New("debug information refers to a missing entry")
	}
	return entry, err
}

func chainValue(chain []*dwarf.Entry, attribute dwarf.Attr) any {
	for _, entry := range chain {
		if value := entry.Val(attribute); value != nil {
			return value
		}
	}
	return nil
}

// refuse finds the optimizations that make a function differ from its declaration, or that
// let calls bypass it.
func (d *nativeDebugInfo) refuse(native *nativeFunction, chain []*dwarf.Entry, function string) error {
	if noReturn, _ := chainValue(chain, dwarfAttrNoReturn).(bool); noReturn {
		return errors.New("the function never returns, so its callers cannot continue after it")
	}
	if native.changedArguments != nil {
		return native.changedArguments
	}
	if isNativeRuntimeFunction(function) {
		return errors.New("the function belongs to the language runtime")
	}
	if origin, ok := chain[0].Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok && d.instances[origin] > 1 {
		return errors.New("the compiler inlined or cloned this function, so an action would miss some calls")
	}
	return nil
}

// changedArguments explains why the arguments can be in other registers than the declaration says.
func changedArguments(chain []*dwarf.Entry, function string) error {
	if convention, _ := chainValue(chain, dwarf.AttrCalling).(int64); convention == dwarfCallNonstandard {
		return errors.New("the compiler changed how this function receives its arguments")
	}
	for _, clone := range []string{".constprop", ".isra", ".part", ".cold"} {
		if strings.Contains(function, clone) {
			return errors.New("the compiler generated this variant of a function")
		}
	}
	return nil
}

func isNativeRuntimeFunction(function string) bool {
	switch function {
	case "malloc", "calloc", "realloc", "free", "_start", "__libc_start_main":
		return true
	}
	for _, prefix := range []string{"pthread_", "__rust_", "__cxa_", "_Unwind_"} {
		if strings.HasPrefix(function, prefix) {
			return true
		}
	}
	return false
}

func (r *nativeReader) signature(chain []*dwarf.Entry) (*actionSignature, error) {
	parameters, err := r.parameters(chain)
	if err != nil {
		return nil, err
	}
	signature := &actionSignature{}
	var next int
	var unknown string
	if offset, ok := chainValue(chain, dwarf.AttrType).(dwarf.Offset); ok {
		result, err := r.value(offset)
		if err != nil {
			return nil, err
		}
		switch {
		case result.opaque != "":
			result.registers = r.textResultRegisters(result)
			if next, ok = r.hiddenResultRegisters(result); !ok {
				unknown = "its register depends on how the function returns " + result.typeName
			}
		case len(result.registers) != 0:
			result.registers = r.abi.results[:len(result.registers)]
		}
		// A Rust function that returns nothing can be described as returning ().
		if result.typ.Size != 0 {
			signature.results = append(signature.results, result.registerValue)
		}
	}

	for _, parameter := range parameters {
		value, err := r.value(parameter.typ)
		if err != nil {
			return nil, err
		}
		value.name = parameter.name
		count := len(value.registers)
		switch {
		case unknown != "":
			value.opaque, value.registers = unknown, nil
		case value.unknownLocation:
			unknown = "it follows an argument whose registers are not known"
		case next+count > len(r.abi.args):
			value.opaque, value.registers = "it is passed on the stack", nil
			// A smaller argument that follows can still use a register on some targets.
			unknown = value.opaque
		default:
			value.registers = r.abi.args[next : next+count]
			next += count
		}
		signature.args = append(signature.args, value.registerValue)
	}
	return signature, nil
}

type nativeParameter struct {
	name string
	typ  dwarf.Offset
}

// parameters prefers the declaration, because the compiled function can lack the
// parameters that it does not use.
func (r *nativeReader) parameters(chain []*dwarf.Entry) ([]nativeParameter, error) {
	declaration := chain[0]
	if chain[0].Val(dwarf.AttrAbstractOrigin) != nil {
		declaration = chain[1]
	}
	if !declaration.Children {
		return nil, nil
	}
	reader := r.data.Reader()
	reader.Seek(declaration.Offset)
	if _, err := reader.Next(); err != nil {
		return nil, err
	}
	var parameters []nativeParameter
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil || entry.Tag == 0 {
			return parameters, err
		}
		if entry.Tag == dwarf.TagFormalParameter {
			offset, ok := entry.Val(dwarf.AttrType).(dwarf.Offset)
			if !ok {
				return nil, errors.New("debug information lacks the type of a parameter")
			}
			name, _ := entry.Val(dwarf.AttrName).(string)
			parameters = append(parameters, nativeParameter{name: name, typ: offset})
		}
		reader.SkipChildren()
	}
}

// nativeValue has as many registers as the value takes. The caller assigns them.
type nativeValue struct {
	registerValue
	unknownLocation bool
	// inMemory and inRegisters tell how a function returns the value. Neither is set
	// when that is not known.
	inMemory    bool
	inRegisters bool
}

// hiddenResultRegisters returns how many argument registers a result takes.
func (r *nativeReader) hiddenResultRegisters(result nativeValue) (count int, known bool) {
	if !r.abi.hiddenResult || result.inRegisters {
		return 0, true
	}
	return 1, result.inMemory
}

// textResultRegisters returns where to read a returned string that actions cannot replace.
func (r *nativeReader) textResultRegisters(result nativeValue) []uint8 {
	// For a large result, C++ returns the address that the caller passed, except on arm64. Rust
	// does not promise it, and optimized functions return something else.
	knownAddress := !result.inMemory || (r.language == nativeCpp && r.abi.hiddenResult)
	if result.text == notText || !knownAddress {
		return nil
	}
	return r.abi.results[:len(result.registers)]
}

func opaqueValue(typ *dwarf.Entry, name string, registers int, reason string) nativeValue {
	size, _ := typ.Val(dwarf.AttrByteSize).(int64)
	return nativeValue{registerValue: registerValue{
		typ: &gometa.Type{Kind: gometa.Struct, Size: uint64(size)}, typeName: name, opaque: reason,
		registers: make([]uint8, registers),
	}}
}

func scalarValue(kind gometa.Kind, size int64, name string) nativeValue {
	return nativeValue{registerValue: registerValue{
		typ: &gometa.Type{Kind: kind, Size: uint64(size)}, typeName: name, registers: make([]uint8, 1),
	}}
}

func (r *nativeReader) value(offset dwarf.Offset) (nativeValue, error) {
	entry, err := r.underlyingType(offset)
	if err != nil {
		return nativeValue{}, err
	}
	name := r.typeName(offset, 0)
	if entry == nil {
		return opaqueValue(&dwarf.Entry{}, name, 0, "it has no value"), nil
	}
	size, _ := entry.Val(dwarf.AttrByteSize).(int64)
	switch entry.Tag {
	case dwarf.TagBaseType:
		return r.baseValue(entry, size, name), nil
	case dwarf.TagEnumerationType:
		return r.enumerationValue(entry, size, name)
	case dwarf.TagPointerType, dwarf.TagReferenceType, dwarf.TagRvalueReferenceType:
		return r.pointerValue(entry, name)
	case dwarf.TagStructType, dwarf.TagClassType, dwarf.TagUnionType:
		return r.aggregateValue(entry, size, name), nil
	}
	value := opaqueValue(entry, name, 0, "actions do not support type "+name)
	value.unknownLocation = true
	return value, nil
}

func (r *nativeReader) baseValue(entry *dwarf.Entry, size int64, name string) nativeValue {
	encoding, _ := entry.Val(dwarf.AttrEncoding).(int64)
	if size == 0 {
		return opaqueValue(entry, name, 0, "it has no value")
	}
	if size > wordBytes {
		value := opaqueValue(entry, name, 0, "type "+name+" is too large")
		value.unknownLocation = true
		value.inRegisters = encoding != dwarfEncodingFloat
		return value
	}
	switch encoding {
	case dwarfEncodingBool:
		return scalarValue(gometa.Bool, size, name)
	case dwarfEncodingSigned, dwarfEncodingChar:
		return scalarValue(signedKind(size), size, name)
	case dwarfEncodingUint, dwarfEncodingUchar:
		return scalarValue(unsignedKind(size), size, name)
	case dwarfEncodingFloat:
		value := scalarValue(gometa.Float64, size, name)
		value.registers = nil
		return value
	case dwarfEncodingUTF:
		if r.language == nativeRust {
			value := opaqueValue(entry, name, 1, "not every number is a valid "+name)
			value.inRegisters = true
			return value
		}
		return scalarValue(unsignedKind(size), size, name)
	}
	value := opaqueValue(entry, name, 0, "actions do not support type "+name)
	value.unknownLocation = true
	return value
}

func signedKind(size int64) gometa.Kind {
	switch size {
	case 1:
		return gometa.Int8
	case 2:
		return gometa.Int16
	case 4:
		return gometa.Int32
	}
	return gometa.Int64
}

func unsignedKind(size int64) gometa.Kind {
	switch size {
	case 1:
		return gometa.Uint8
	case 2:
		return gometa.Uint16
	case 4:
		return gometa.Uint32
	}
	return gometa.Uint64
}

func (r *nativeReader) enumerationValue(entry *dwarf.Entry, size int64, name string) (nativeValue, error) {
	if r.language == nativeRust {
		value := opaqueValue(entry, name, 1, "not every number is a valid "+name)
		value.inRegisters = true
		return value, nil
	}
	if offset, ok := entry.Val(dwarf.AttrType).(dwarf.Offset); ok {
		value, err := r.value(offset)
		value.typeName = name
		return value, err
	}
	return scalarValue(signedKind(size), size, name), nil
}

func (r *nativeReader) pointerValue(entry *dwarf.Entry, name string) (nativeValue, error) {
	value := scalarValue(gometa.Pointer, wordBytes, name)
	if r.language == nativeRust {
		value.rejectsZero = !strings.HasPrefix(name, "*")
		if offset, ok := entry.Val(dwarf.AttrType).(dwarf.Offset); ok && value.rejectsZero {
			target, err := r.underlyingType(offset)
			if err != nil || target == nil {
				return value, err
			}
			value.text, value.textOffset = r.rustStringText(target)
		}
		return value, nil
	}
	value.rejectsZero = entry.Tag != dwarf.TagPointerType
	offset, ok := entry.Val(dwarf.AttrType).(dwarf.Offset)
	if !ok {
		return value, nil
	}
	target, err := r.underlyingType(offset)
	if err != nil || target == nil {
		return value, err
	}
	targetName, _ := target.Val(dwarf.AttrName).(string)
	switch {
	case targetName == "char" && !value.rejectsZero:
		value.typ.Kind = gometa.String
		value.encoding = dynaction.BpfActionStringEncodingK_actionStringTerminated
		value.text = textTerminated
		value.mutableText = !r.isConst(offset)
	case r.isStandardString(target, targetName):
		value.typ.Kind = gometa.String
		value.encoding = dynaction.BpfActionStringEncodingK_actionStringIndirect
		value.text = textHeader
	}
	return value, nil
}

// isStandardString recognizes the std::string of libstdc++. libc++ has another layout.
func (r *nativeReader) isStandardString(entry *dwarf.Entry, name string) bool {
	if !strings.HasPrefix(name, "basic_string<char, ") {
		return false
	}
	length, ok := r.member(entry, "_M_string_length")
	return ok && length.offset == wordBytes
}

// isStandardStringView recognizes the std::string_view of libstdc++.
func (r *nativeReader) isStandardStringView(entry *dwarf.Entry, name string) bool {
	if !strings.HasPrefix(name, "basic_string_view<char, ") {
		return false
	}
	length, hasLength := r.member(entry, "_M_len")
	text, hasText := r.member(entry, "_M_str")
	return hasLength && hasText && length.offset == 0 && text.offset == wordBytes
}

type nativeMember struct {
	offset uint64
	typ    *dwarf.Entry
}

func (r *nativeReader) member(entry *dwarf.Entry, name string) (nativeMember, bool) {
	if !entry.Children {
		return nativeMember{}, false
	}
	reader := r.data.Reader()
	reader.Seek(entry.Offset)
	if _, err := reader.Next(); err != nil {
		return nativeMember{}, false
	}
	for {
		member, err := reader.Next()
		if err != nil || member == nil || member.Tag == 0 {
			return nativeMember{}, false
		}
		if memberName, _ := member.Val(dwarf.AttrName).(string); member.Tag == dwarf.TagMember && memberName == name {
			offset, _ := member.Val(dwarf.AttrDataMemberLoc).(int64)
			typeOffset, _ := member.Val(dwarf.AttrType).(dwarf.Offset)
			typ, err := r.underlyingType(typeOffset)
			return nativeMember{offset: uint64(offset), typ: typ}, err == nil && typ != nil
		}
		reader.SkipChildren()
	}
}

// rustStringText finds the address and the length in a String, whose layout differs between
// versions of Rust.
func (r *nativeReader) rustStringText(entry *dwarf.Entry) (textEncoding, uint64) {
	if name, _ := entry.Val(dwarf.AttrName).(string); name != "String" {
		return notText, 0
	}
	vector, ok := r.member(entry, "vec")
	if !ok {
		return notText, 0
	}
	length, ok := r.member(vector.typ, "len")
	if !ok {
		return notText, 0
	}
	address := vector
	// Versions of Rust differ in how many of these structures are around the address.
	for _, name := range []string{"buf", "inner", "ptr", "pointer", "pointer"} {
		if next, ok := r.member(address.typ, name); ok {
			address = nativeMember{offset: address.offset + next.offset, typ: next.typ}
		}
	}
	if address.typ.Tag != dwarf.TagPointerType || vector.offset+length.offset != address.offset+wordBytes {
		return notText, 0
	}
	return textHeader, address.offset
}

// isConst reports whether the type is const, possibly through aliases.
func (r *nativeReader) isConst(offset dwarf.Offset) bool {
	const maxDepth = 32
	for range maxDepth {
		entry, err := r.entryAt(offset)
		if err != nil || !isTypeWrapper(entry.Tag) {
			return false
		}
		if entry.Tag == dwarf.TagConstType {
			return true
		}
		var ok bool
		if offset, ok = entry.Val(dwarf.AttrType).(dwarf.Offset); !ok {
			return false
		}
	}
	return false
}

func (r *nativeReader) aggregateValue(entry *dwarf.Entry, size int64, name string) nativeValue {
	reason := "actions do not support type " + name
	if r.language == nativeRust {
		return r.rustAggregateValue(entry, size, name, reason)
	}
	entryName, _ := entry.Val(dwarf.AttrName).(string)
	switch {
	case r.language != nativeCpp:
	case r.isStandardString(entry, entryName):
		// Its copy constructor makes every ABI pass it by reference.
		value := opaqueValue(entry, name, 1, reason)
		value.text = textHeader
		value.inMemory = true
		return value
	case r.isStandardStringView(entry, entryName):
		value := opaqueValue(entry, name, 2, reason)
		value.text = textLengthFirst
		value.inRegisters = true
		return value
	}
	convention, _ := entry.Val(dwarf.AttrCalling).(int64)
	byReference := convention == dwarfPassByReference
	knownConvention := r.language == nativeC || convention != 0
	value := opaqueValue(entry, name, 0, reason)
	value.inMemory = size > 2*wordBytes || byReference
	value.inRegisters = !value.inMemory && knownConvention
	switch {
	case byReference:
		value.registers = make([]uint8, 1)
	case size > 2*wordBytes && knownConvention && runtime.GOARCH == "arm64":
		value.registers = make([]uint8, 1)
	case size > 2*wordBytes && knownConvention:
		// The value itself is on the stack.
	default:
		value.unknownLocation = true
	}
	return value
}

func (r *nativeReader) rustAggregateValue(entry *dwarf.Entry, size int64, name, reason string) nativeValue {
	switch {
	case size == 0:
		return opaqueValue(entry, name, 0, "it has no value")
	case name == "&str":
		value := scalarValue(gometa.String, size, name)
		value.registers = make([]uint8, 2)
		value.text = textInRegisters
		value.zero = []uint64{1, 0} // An empty string still needs an address that is not null.
		return value
	case size == wordBytes && (strings.HasPrefix(name, "core::option::Option<&") || strings.HasPrefix(name, "Option<&")):
		return scalarValue(gometa.Pointer, size, name)
	case size == 2*wordBytes && (strings.HasPrefix(name, "&[") || strings.HasPrefix(name, "&mut [")):
		value := opaqueValue(entry, name, 2, reason)
		value.inRegisters = true
		return value
	case size > 2*wordBytes:
		value := opaqueValue(entry, name, 1, reason)
		value.inMemory = true
		value.text, value.textOffset = r.rustStringText(entry)
		return value
	}
	value := opaqueValue(entry, name, 0, reason)
	value.unknownLocation = true
	value.inRegisters = true
	return value
}

// underlyingType removes aliases and qualifiers. It returns nil for void.
func (r *nativeReader) underlyingType(offset dwarf.Offset) (*dwarf.Entry, error) {
	const maxDepth = 32
	for range maxDepth {
		entry, err := r.entryAt(offset)
		if err != nil {
			return nil, err
		}
		if !isTypeWrapper(entry.Tag) {
			return entry, nil
		}
		next, ok := entry.Val(dwarf.AttrType).(dwarf.Offset)
		if !ok {
			return nil, nil
		}
		offset = next
	}
	return nil, errors.New("debug information has a type cycle")
}

func isTypeWrapper(tag dwarf.Tag) bool {
	switch tag {
	case dwarf.TagTypedef, dwarf.TagConstType, dwarf.TagVolatileType, dwarf.TagRestrictType, dwarf.TagAtomicType:
		return true
	}
	return false
}

func (r *nativeReader) typeName(offset dwarf.Offset, depth int) string {
	const maxDepth = 8
	entry, err := r.entryAt(offset)
	if err != nil || depth > maxDepth {
		return "?"
	}
	if name, ok := entry.Val(dwarf.AttrName).(string); ok {
		return name
	}
	target := "void"
	if next, ok := entry.Val(dwarf.AttrType).(dwarf.Offset); ok {
		target = r.typeName(next, depth+1)
	}
	switch entry.Tag {
	case dwarf.TagPointerType:
		return target + "*"
	case dwarf.TagReferenceType:
		return target + "&"
	case dwarf.TagRvalueReferenceType:
		return target + "&&"
	case dwarf.TagConstType:
		if strings.HasSuffix(target, "*") {
			return target + " const"
		}
		return "const " + target
	case dwarf.TagSubroutineType:
		return target + "()"
	case dwarf.TagStructType, dwarf.TagClassType, dwarf.TagUnionType, dwarf.TagEnumerationType:
		return "unnamed type"
	}
	return target
}
