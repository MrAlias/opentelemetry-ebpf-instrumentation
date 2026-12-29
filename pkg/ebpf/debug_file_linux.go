// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/elf"
	"encoding/hex"
	"path/filepath"
)

const debugFileDirectory = "/usr/lib/debug/.build-id"

// openDebugFile finds the separate debug information of an executable that was stripped, at the
// path that debuggers use. It looks in the filesystem of the process first, and then in OBI's.
// It returns nil when there is none.
func openDebugFile(exePath string, ef *elf.File) *elf.File {
	id := gnuBuildID(ef)
	if len(id) < 2 {
		return nil
	}
	name := hex.EncodeToString(id)
	path := filepath.Join(debugFileDirectory, name[:2], name[2:]+".debug")
	for _, root := range []string{filepath.Join(filepath.Dir(exePath), "root"), "/"} {
		debugFile, err := elf.Open(filepath.Join(root, path))
		if err != nil {
			continue
		}
		if string(gnuBuildID(debugFile)) == string(id) {
			return debugFile
		}
		debugFile.Close()
	}
	return nil
}

// withDebugInfo calls use with the file that has the debug information of an executable, which is
// the executable itself unless there is a separate file.
func withDebugInfo(exePath string, ef *elf.File, use func(*elf.File)) {
	if ef.Section(".debug_info") == nil {
		if debugFile := openDebugFile(exePath, ef); debugFile != nil {
			defer debugFile.Close()
			use(debugFile)
			return
		}
	}
	use(ef)
}

func gnuBuildID(ef *elf.File) []byte {
	const (
		headerSize = 12
		owner      = "GNU\x00"
	)
	section := ef.Section(".note.gnu.build-id")
	if section == nil || section.Type != elf.SHT_NOTE {
		return nil
	}
	note, err := section.Data()
	if err != nil || len(note) < headerSize+len(owner) || string(note[headerSize:headerSize+len(owner)]) != owner {
		return nil
	}
	id := note[headerSize+len(owner):]
	return id[:min(uint64(len(id)), uint64(ef.ByteOrder.Uint32(note[4:])))]
}
