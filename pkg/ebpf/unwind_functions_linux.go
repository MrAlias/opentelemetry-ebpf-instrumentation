// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"strings"
)

// Pointer encodings of .eh_frame. The low bits are the format, and the high ones what it is relative to.
const (
	ehPointerFormat   = 0x0f
	ehPointerRelative = 0x70
	ehPointerPCRel    = 0x10

	ehPointerAbsolute = 0x00
	ehPointerUdata2   = 0x02
	ehPointerUdata4   = 0x03
	ehPointerUdata8   = 0x04
	ehPointerSdata2   = 0x0a
	ehPointerSdata4   = 0x0b
	ehPointerSdata8   = 0x0c
)

// Call frame instructions that say nothing about the frame at the current address.
const (
	cfaNop         = 0x00
	cfaSetLocation = 0x01
	cfaAdvance1    = 0x02
	cfaAdvance2    = 0x03
	cfaAdvance4    = 0x04
	cfaAdvance     = 0x40
	cfaHighBits    = 0xc0
)

const ehExtendedLength = 0xffffffff

var errUnwindTable = errors.New("malformed .eh_frame")

// unwindCIE holds what the entries of functions share.
type unwindCIE struct {
	pointerEncoding byte
	augmented       bool
	signalFrame     bool
}

type unwindReader struct {
	data    []byte
	address uint64
	order   binary.ByteOrder
	pos     int
	failed  bool
}

func (r *unwindReader) take(size int) []byte {
	if r.failed || size < 0 || size > len(r.data)-r.pos {
		r.failed = true
		return make([]byte, max(0, min(size, 8)))
	}
	r.pos += size
	return r.data[r.pos-size : r.pos]
}

func (r *unwindReader) byte() byte     { return r.take(1)[0] }
func (r *unwindReader) uint32() uint32 { return r.order.Uint32(r.take(4)) }
func (r *unwindReader) uint64() uint64 { return r.order.Uint64(r.take(8)) }

func (r *unwindReader) uleb128() uint64 {
	const maxShift = 63
	var value uint64
	for shift := 0; shift <= maxShift; shift += 7 {
		b := r.byte()
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return value
		}
	}
	r.failed = true
	return 0
}

func (r *unwindReader) text() string {
	var text strings.Builder
	for b := r.byte(); b != 0 && !r.failed; b = r.byte() {
		text.WriteByte(b)
	}
	return text.String()
}

func (r *unwindReader) pointer(encoding byte) uint64 {
	base := uint64(0)
	switch encoding & ehPointerRelative {
	case 0:
	case ehPointerPCRel:
		base = r.address + uint64(r.pos)
	default:
		r.failed = true
	}
	switch encoding & ehPointerFormat {
	case ehPointerAbsolute, ehPointerUdata8, ehPointerSdata8:
		return base + r.uint64()
	case ehPointerUdata4:
		return base + uint64(r.uint32())
	case ehPointerSdata4:
		return base + uint64(int64(int32(r.uint32())))
	case ehPointerUdata2:
		return base + uint64(r.order.Uint16(r.take(2)))
	case ehPointerSdata2:
		return base + uint64(int64(int16(r.order.Uint16(r.take(2)))))
	}
	r.failed = true
	return 0
}

// unwindFunctions returns the functions in the unwind tables, which stripping keeps because
// exceptions and panics need them.
func unwindFunctions(ef *elf.File) ([]functionLocation, error) {
	section := ef.Section(".eh_frame")
	if section == nil || section.Type == elf.SHT_NOBITS || ef.Class != elf.ELFCLASS64 {
		return nil, errors.New("executable has no unwind tables")
	}
	data, err := section.Data()
	if err != nil {
		return nil, err
	}
	reader := &unwindReader{data: data, address: section.Addr, order: ef.ByteOrder}
	cies := map[int]unwindCIE{}
	var functions []functionLocation
	for reader.pos < len(data) {
		length := uint64(reader.uint32())
		if length == 0 {
			// Linkers can leave the terminator of one input file in the middle.
			continue
		}
		if length == ehExtendedLength {
			length = reader.uint64()
		}
		start := reader.pos
		if reader.failed || length > uint64(len(data)-start) {
			return functions, errUnwindTable
		}
		entry := &unwindReader{data: data[:start+int(length)], address: section.Addr, order: ef.ByteOrder, pos: start}
		reader.pos = len(entry.data)

		ciePointer := entry.uint32()
		if ciePointer == 0 {
			if cie, ok := entry.cie(); ok {
				cies[start] = cie
			}
			continue
		}
		// The pointer counts back from itself to the length of the CIE.
		const lengthSize = 4
		cie, found := cies[start-int(ciePointer)+lengthSize]
		if !found || cie.signalFrame {
			continue
		}
		if function, ok := entry.function(cie); ok && function.address != ef.Entry && isFunctionSection(ef, function.address) {
			functions = append(functions, function)
		}
	}
	return functions, nil
}

func (r *unwindReader) cie() (unwindCIE, bool) {
	cie := unwindCIE{pointerEncoding: ehPointerAbsolute}
	version := r.byte()
	augmentation := r.text()
	r.uleb128() // code alignment
	r.uleb128() // data alignment, whose sign does not matter here
	if version == 1 {
		r.byte()
	} else {
		r.uleb128()
	}
	rest, augmented := strings.CutPrefix(augmentation, "z")
	if !augmented {
		return cie, augmentation == "" && !r.failed
	}
	cie.augmented = true
	r.uleb128()
	for _, letter := range rest {
		switch letter {
		case 'R':
			cie.pointerEncoding = r.byte()
		case 'L':
			r.byte()
		case 'P':
			// Only the size of the pointer matters.
			r.pointer(r.byte() & ehPointerFormat)
		case 'S':
			cie.signalFrame = true
		case 'B': // arm64 pointer authentication
		default:
			return cie, false
		}
	}
	return cie, !r.failed
}

// function returns false for code that is not entered by a call. A return probe there would take
// another value on the stack for the return address and crash the process.
func (r *unwindReader) function(cie unwindCIE) (functionLocation, bool) {
	function := functionLocation{address: r.pointer(cie.pointerEncoding)}
	function.size = r.pointer(cie.pointerEncoding & ehPointerFormat)
	if cie.augmented {
		r.take(int(r.uleb128()))
	}
	return function, !r.failed && function.address != 0 && function.size != 0 && !r.startsWithFrame()
}

// startsWithFrame reports whether the frame already differs from the one after a call. This is
// how the split parts of functions look.
func (r *unwindReader) startsWithFrame() bool {
	for r.pos < len(r.data) {
		instruction := r.byte()
		if instruction&cfaHighBits == cfaAdvance {
			return false
		}
		switch instruction {
		case cfaNop:
		case cfaSetLocation, cfaAdvance1, cfaAdvance2, cfaAdvance4:
			return false
		default:
			return true
		}
	}
	return false
}

func isFunctionSection(ef *elf.File, address uint64) bool {
	for _, section := range ef.Sections {
		if section.Flags&elf.SHF_EXECINSTR != 0 && address >= section.Addr && address-section.Addr < section.Size {
			// The others hold stubs that the linker generates.
			return !strings.HasPrefix(section.Name, ".plt") && section.Name != ".init" && section.Name != ".fini"
		}
	}
	return false
}
