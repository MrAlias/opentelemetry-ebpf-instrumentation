// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux || !amd64

package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import "errors"

var errThreadBusy = errors.New("the thread is not blocked in a system call")

type remoteThread struct{}

func withThread(_, _ int, _ func(*remoteThread) error) error {
	return errors.New("actions on Python and Ruby functions require Linux on amd64")
}

func (*remoteThread) store(string) (uint64, error) { return 0, errors.ErrUnsupported }

func (*remoteThread) call(uint64, ...uint64) (uint64, error) { return 0, errors.ErrUnsupported }

func (*remoteThread) interruptSyscall() {}
