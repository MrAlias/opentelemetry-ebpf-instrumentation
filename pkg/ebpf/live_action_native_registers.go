// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"go.opentelemetry.io/obi/pkg/internal/goexec"
)

// keepsUnusedRegisters reports whether callers can rely on a function to preserve an
// argument register that it does not change. GCC does that between functions of one
// source file from -O2 on (-fipa-ra).
func keepsUnusedRegisters(producer string) bool {
	if !strings.HasPrefix(producer, "GNU C") || strings.Contains(producer, "-fno-ipa-ra") {
		return false
	}
	for _, flag := range []string{"-O2", "-O3", "-Os", "-Ofast", "-fipa-ra"} {
		if strings.Contains(producer, " "+flag) {
			return true
		}
	}
	return false
}

var x86ArgumentRegisters = map[x86asm.Reg]uint8{
	x86asm.DIB: 3, x86asm.DI: 3, x86asm.EDI: 3, x86asm.RDI: 3,
	x86asm.SIB: 4, x86asm.SI: 4, x86asm.ESI: 4, x86asm.RSI: 4,
	x86asm.DL: 9, x86asm.DX: 9, x86asm.EDX: 9, x86asm.RDX: 9,
	x86asm.CL: 2, x86asm.CX: 2, x86asm.ECX: 2, x86asm.RCX: 2,
	x86asm.R8B: 5, x86asm.R8W: 5, x86asm.R8L: 5, x86asm.R8: 5,
	x86asm.R9B: 6, x86asm.R9W: 6, x86asm.R9L: 6, x86asm.R9: 6,
}

var endBranch64 = []byte{0xf3, 0x0f, 0x1e, 0xfa}

// overwrittenRegisters returns the argument registers that the function changes, up to
// the first instruction that the disassembler does not know.
func overwrittenRegisters(code []byte) map[uint8]bool {
	overwritten := map[uint8]bool{}
	if runtime.GOARCH != "amd64" {
		return overwritten
	}
	code = bytes.TrimPrefix(code, endBranch64)
	for len(code) > 0 {
		instruction, err := x86asm.Decode(code, 64)
		if err != nil {
			break
		}
		if register, ok := instruction.Args[0].(x86asm.Reg); ok && changesFirstOperand(instruction.Op) {
			if argument, ok := x86ArgumentRegisters[register]; ok {
				overwritten[argument] = true
			}
		}
		code = code[instruction.Len:]
	}
	return overwritten
}

func changesFirstOperand(op x86asm.Op) bool {
	switch op {
	case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.LEA, x86asm.XOR, x86asm.ADD, x86asm.SUB,
		x86asm.AND, x86asm.OR, x86asm.IMUL, x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.NEG, x86asm.NOT, x86asm.POP:
		return true
	}
	return false
}

func (f *nativeFunction) checkReplacedArguments(ef *elf.File, location functionLocation, replaced map[string]string) error {
	if !f.preservesRegisters || len(replaced) == 0 {
		return nil
	}
	code := make([]byte, location.size)
	size, err := elfReadFunctionBytes(ef, location.address, code)
	if err != nil {
		return err
	}
	overwritten := overwrittenRegisters(code[:size])
	for name := range replaced {
		argument, err := f.arg(name)
		if err != nil {
			return err
		}
		for _, register := range argument.registers {
			if !overwritten[register] {
				return fmt.Errorf("set_args: callers can rely on this function to keep the register of %s, "+
					"because it was built with GCC's -fipa-ra optimization", name)
			}
		}
	}
	return nil
}

// returnInstruction finds where a skipped call resumes. The return address is on top of
// the stack at the entry of every function, so a function that has no return
// instruction, because it ends in a jump, can use the one of another function.
func returnInstruction(ef *elf.File, function functionLocation, others map[string]functionLocation) (uint64, error) {
	const maxFunctions = 1000
	if found := returnAddresses(ef, function); len(found) != 0 {
		return found[0], nil
	}
	tried := 0
	for _, other := range others {
		if found := returnAddresses(ef, other); len(found) != 0 {
			return found[0], nil
		}
		if tried++; tried == maxFunctions {
			break
		}
	}
	return 0, errors.New("the executable has no return instruction to resume at")
}

func returnAddresses(ef *elf.File, function functionLocation) []uint64 {
	if function.size == 0 {
		return nil
	}
	code := make([]byte, function.size)
	if _, err := elfReadFunctionBytes(ef, function.address, code); err != nil {
		return nil
	}
	// An instruction that cannot be decoded ends the search, but what was found before it is valid.
	addresses, _ := goexec.FindReturnOffsets(function.address, code)
	return addresses
}
