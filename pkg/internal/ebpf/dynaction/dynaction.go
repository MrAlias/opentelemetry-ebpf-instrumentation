// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package dynaction loads and attaches the eBPF program that changes how a
// function of a running process executes.
package dynaction // import "go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"

import (
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/ebpf/uprobe"
)

//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -target amd64,arm64 -type action_operator -type action_counter -type action_string_encoding Bpf ../../../../bpf/dynaction/dynaction.c -- -I../../../../bpf

// ErrRegisterWritesUnsupported means that the kernel verifier refused a uprobe
// program that writes registers.
var ErrRegisterWritesUnsupported = errors.New("this kernel does not let uprobes change registers, which needs Linux 6.18 or newer; dry_run still works")

type (
	Definition = BpfDynamicAction
	Operator   = BpfActionOperator

	StringEncoding = BpfActionStringEncoding
)

type Target struct {
	Executable *link.Executable
	Path       string
	PID        uint32
	Offset     uint64
}

// Action is one attached program. The kernel detaches it if OBI exits for any
// reason, because the link is never pinned.
type Action struct {
	objects BpfObjects
	link    io.Closer
}

// CheckRegisterWrites loads a program that writes a register, without attaching it.
func CheckRegisterWrites() error {
	action, err := load(&Definition{WriteCount: 1})
	if err != nil {
		return err
	}
	return action.objects.Close()
}

func load(definition *Definition) (*Action, error) {
	spec, err := LoadBpf()
	if err != nil {
		return nil, err
	}
	if err := spec.Variables[BpfVarAction].Set(definition); err != nil {
		return nil, fmt.Errorf("setting action definition: %w", err)
	}
	uprobe.PrepareSpecs(spec)

	action := &Action{}
	if err := spec.LoadAndAssign(&action.objects, nil); err != nil {
		var verifierError *ebpf.VerifierError
		if definition.DryRun == 0 && errors.As(err, &verifierError) && errors.Is(err, unix.EACCES) {
			return nil, fmt.Errorf("%w: %w", ErrRegisterWritesUnsupported, err)
		}
		return nil, fmt.Errorf("loading action program: %w", err)
	}
	return action, nil
}

func Attach(target Target, definition *Definition) (*Action, error) {
	action, err := load(definition)
	if err != nil {
		return nil, err
	}
	action.link, err = uprobe.Attach(target.Executable, target.Path, action.objects.ObiDynamicAction, uprobe.Options{
		Addresses: []uint64{target.Offset},
		PID:       target.PID,
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("attaching action: %w", err), action.objects.Close())
	}
	return action, nil
}

// Counts returns how many calls reached the action and how many satisfied its conditions.
func (a *Action) Counts() (calls, matched uint64, err error) {
	counters := a.objects.ActionCounters
	if err := counters.Lookup(uint32(BpfActionCounterK_actionCounterCalls), &calls); err != nil {
		return 0, 0, err
	}
	if err := counters.Lookup(uint32(BpfActionCounterK_actionCounterMatched), &matched); err != nil {
		return 0, 0, err
	}
	return calls, matched, nil
}

func (a *Action) Close() error {
	return errors.Join(a.link.Close(), a.objects.Close())
}
