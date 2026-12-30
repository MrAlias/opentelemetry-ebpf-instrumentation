// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/elf"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/gometa"
)

// textEncoding tells where the bytes and the length of a string are.
type textEncoding uint8

const (
	notText         textEncoding = iota
	textInRegisters              // address, then length
	textLengthFirst              // length, then address
	textTerminated               // address of a NUL-terminated string
	textHeader                   // address of a structure that holds the address, then the length
)

const nativeDebugInfoIdleTime = time.Minute

// nativeDebugInfoCache keeps the debug information of one executable between the many
// functions that a rule can select. It is dropped when idle, because it can be large.
type nativeDebugInfoCache struct {
	mu       sync.Mutex
	identity symbolIdentity
	info     *nativeDebugInfo
	err      error
	loaded   bool
	expiry   *time.Timer
}

func (c *nativeDebugInfoCache) resolve(identity symbolIdentity, exePath string, ef *elf.File, function string, location functionLocation) (*nativeFunction, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded || c.identity != identity {
		c.identity, c.loaded = identity, true
		withDebugInfo(exePath, ef, func(debugInfo *elf.File) { c.info, c.err = readBoundedDebugInfo(debugInfo) })
	}
	if c.expiry == nil {
		c.expiry = time.AfterFunc(nativeDebugInfoIdleTime, c.drop)
	} else {
		c.expiry.Reset(nativeDebugInfoIdleTime)
	}
	if c.err != nil {
		return nil, c.err
	}
	return c.info.resolve(function, location)
}

func (c *nativeDebugInfoCache) drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.info, c.err, c.loaded = nil, nil, false
}

func readBoundedDebugInfo(ef *elf.File) (*nativeDebugInfo, error) {
	section := ef.Section(".debug_info")
	if section == nil {
		return nil, errors.New("the executable has no debug information")
	}
	if section.Size > maxDebugInfoBytes {
		return nil, fmt.Errorf("the executable has more than %d MB of debug information", maxDebugInfoBytes>>20)
	}
	return readNativeDebugInfo(ef)
}

// nativeSpanCapture tells BPF how to read the arguments and results of a C, C++, or Rust function.
func (c *SymbolCache) nativeSpanCapture(exePath string, ef *elf.File, function string, location functionLocation, arch string) (CompiledCustomSpanSpec, []AutoAttrSlot, error) {
	identity, err := executableIdentity(exePath)
	if err != nil {
		return CompiledCustomSpanSpec{}, nil, err
	}
	native, err := c.debugInfo.resolve(identity, exePath, ef, function, location)
	if err != nil {
		return CompiledCustomSpanSpec{}, nil, err
	}
	if native.changedArguments != nil {
		return CompiledCustomSpanSpec{}, nil, native.changedArguments
	}
	compiled, slots := native.capture(arch)
	return compiled, slots, nil
}

func (f *nativeFunction) capture(arch string) (CompiledCustomSpanSpec, []AutoAttrSlot) {
	args, argSlots := captureValues(f.args, "arg", arch)
	results, resultSlots := captureValues(f.results, "return", arch)
	for i := range resultSlots {
		resultSlots[i].Return = true
	}
	compiled := CompiledCustomSpanSpec{}
	compiled.Spec.Args, compiled.Spec.ArgCount = args, uint16(min(len(f.args), obiUSDTMaxArgs))
	compiled.Spec.ReturnArgs, compiled.Spec.ReturnArgCount = results, uint16(len(f.results))
	return compiled, append(argSlots, resultSlots...)
}

// captureValues keeps the position of each value, and has no slot for those it cannot read.
func captureValues(values []registerValue, prefix, arch string) ([obiUSDTMaxArgs]obiUSDTArgSpec, []AutoAttrSlot) {
	var specs [obiUSDTMaxArgs]obiUSDTArgSpec
	var slots []AutoAttrSlot
	for i := range values[:min(len(values), obiUSDTMaxArgs)] {
		if prefix == "arg" && values[i].mutableText {
			continue
		}
		spec, attrType, ok := captureValue(&values[i], arch)
		if !ok {
			continue
		}
		specs[i] = spec
		slots = append(slots, AutoAttrSlot{ArgIdx: uint8(i), Name: prefix + strconv.Itoa(i), Type: attrType})
	}
	return specs, slots
}

func captureValue(value *registerValue, arch string) (obiUSDTArgSpec, config.CustomSpanAttrType, bool) {
	registers := make([]int16, len(value.registers))
	for i, register := range value.registers {
		registers[i] = actionRegisterOffset(arch, register)
	}
	if len(registers) == 0 {
		return obiUSDTArgSpec{}, "", false
	}
	spec := obiUSDTArgSpec{RegOff: registers[0]}
	switch value.text {
	case textInRegisters:
		spec.ArgType = obiUSDTArgGoString
		spec.ValOff = uint64(registers[1])
	case textLengthFirst:
		spec.ArgType = obiUSDTArgGoString
		spec.RegOff, spec.ValOff = registers[1], uint64(registers[0])
	case textTerminated:
		spec.ArgType = obiUSDTArgRegDerefStr
	case textHeader:
		spec.ArgType = obiUSDTArgPtrFieldGoString
		spec.ValOff = value.textOffset
	case notText:
		if value.opaque != "" || (!isInteger(value.typ.Kind) && value.typ.Kind != gometa.Bool) {
			return obiUSDTArgSpec{}, "", false
		}
		size, signed := uint8(value.typ.Size), isSignedInteger(value.typ.Kind)
		spec.ArgType = obiUSDTArgReg
		spec.ArgBitshift = sizeToBitshift(size)
		spec.ArgSigned = boolToU8(signed)
		return spec, scalarAttrType(value.typ.Kind, size, signed), true
	}
	return spec, config.CustomSpanAttrString, true
}

// actionRegisterOffset converts a position in the register table of actions, which are the Go
// argument registers followed by DX on amd64, to an offset in pt_regs.
func actionRegisterOffset(arch string, register uint8) int16 {
	if arch == "amd64" && int(register) == len(amd64GoRegabiOffsets) {
		return x86RegisterOffsets["rdx"]
	}
	offset, _ := fnArgRegOffset(arch, register, FunctionLangGo)
	return offset
}
