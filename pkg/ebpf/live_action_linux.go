// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/ebpf"

import (
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	goversion "go/version"
	"io"
	"time"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
)

// Go passes arguments in registers since 1.17 on amd64 and 1.18 on arm64.
const minActionGoVersion = "go1.18"

// AttachLiveAction changes how a function of the process executes until the
// returned closer is closed or the action expires, whichever happens first.
func (pt *ProcessTracer) AttachLiveAction(pid app.PID, action *config.DynamicActionSpec, expires time.Time) (io.Closer, error) {
	pt.instrumentablesMu.Lock()
	defer pt.instrumentablesMu.Unlock()
	if pt.stopped {
		return nil, errTracerStopped
	}
	exePath, exeIno, err := resolveExePath(pid)
	if err != nil {
		return nil, fmt.Errorf("target PID %d is unavailable: %w", pid, err)
	}
	elfFile, err := elf.Open(exePath)
	if err != nil {
		return nil, fmt.Errorf("open target ELF: %w", err)
	}
	defer elfFile.Close()
	if err := requireRegisterABI(exePath, elfFile); err != nil {
		return nil, err
	}

	target, err := pt.resolveActionTarget(pid, exePath, exeIno, elfFile, action.Function)
	if err != nil {
		return nil, err
	}
	signature, err := resolveActionSignature(elfFile, action.Function)
	if err != nil {
		return nil, fmt.Errorf("function %q: %w", action.Function, err)
	}
	definition, err := signature.compile(action)
	if err != nil {
		return nil, fmt.Errorf("function %q: %w", action.Function, err)
	}
	definition.EntryIp = target.AbsIP
	if action.Skip != nil {
		definition.ReturnIp = target.ReturnRelIPs[0] + target.AbsIP - target.RelIP
	}
	definition.ExpiresNs, err = monotonicNanoseconds(expires)
	if err != nil {
		return nil, err
	}

	exe, err := link.OpenExecutable(exePath)
	if err != nil {
		return nil, fmt.Errorf("open target for uprobe: %w", err)
	}
	return dynaction.Attach(dynaction.Target{
		Executable: exe, Path: exePath, PID: uint32(pid), Offset: target.RelIP,
	}, definition)
}

func requireRegisterABI(path string, elfFile *elf.File) error {
	if DetectFunctionLang(elfFile) != FunctionLangGo {
		return errors.New("actions support Go executables only")
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading Go version: %w", err)
	}
	if goversion.Compare(info.GoVersion, minActionGoVersion) < 0 {
		return fmt.Errorf("actions need an executable built with %s or newer, not %s", minActionGoVersion, info.GoVersion)
	}
	return nil
}

func (pt *ProcessTracer) resolveActionTarget(pid app.PID, exePath string, exeIno uint64, elfFile *elf.File, function string) (usdtTarget, error) {
	symbols, err := pt.symbols.symbols(exePath, elfFile)
	if err != nil {
		return usdtTarget{}, err
	}
	location, ok := symbols[function]
	if !ok {
		return usdtTarget{}, fmt.Errorf("function %q not found", function)
	}
	maps, err := processMaps(pid)
	if err != nil {
		return usdtTarget{}, fmt.Errorf("read target mappings: %w", err)
	}
	mappedPath := exeMappedPath(maps, exePath, exeIno)
	if mappedPath == "" {
		return usdtTarget{}, fmt.Errorf("target PID %d has no executable mapping", pid)
	}
	return functionTargetAt(elfFile, pid, maps, mappedPath, function, obiUSDTSpec{}, location.address, location.size)
}

// monotonicNanoseconds converts to the clock that BPF programs read.
func monotonicNanoseconds(deadline time.Time) (uint64, error) {
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return 0, fmt.Errorf("reading monotonic clock: %w", err)
	}
	return uint64(now.Nano() + time.Until(deadline).Nanoseconds()), nil
}
