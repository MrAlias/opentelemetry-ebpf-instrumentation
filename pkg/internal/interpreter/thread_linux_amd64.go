// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	threadStopTimeout = time.Second
	// A remote function can wait for a lock of the interpreter. Giving up on it would corrupt the
	// interpreter, so this is only a last resort.
	remoteCallTimeout = 30 * time.Second
	threadPollDelay   = 200 * time.Microsecond

	redZoneSize       = 128
	stackAlignment    = 16
	returnAddressSize = 8
	// Large enough for the AVX-512 and AMX state.
	maxExtendedState = 16 << 10

	// Error codes the kernel leaves in rax when a stop interrupts a blocking syscall.
	errRestartSys    = 512
	errRestartNoHand = 514
	errRestartBlock  = 516
)

var (
	syscallInstruction = []byte{0x0f, 0x05}

	errThreadBusy = errors.New("the thread is not blocked in a system call")
)

// remoteThread is a stopped thread of another process that can run functions on behalf of OBI.
type remoteThread struct {
	tid    int
	memory *os.File
	saved  unix.PtraceRegs
}

// withThread stops a thread that is blocked in a system call, runs fn, and lets the thread
// continue where it was. A blocked thread holds no lock that the remote functions need.
func withThread(pid, tid int, fn func(*remoteThread) error) (err error) {
	// The kernel accepts ptrace requests only from the thread that attached.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	memory, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer memory.Close()

	if err := unix.PtraceSeize(tid); err != nil {
		return fmt.Errorf("attaching to thread %d: %w", tid, err)
	}
	t := &remoteThread{tid: tid, memory: memory}
	// Exiting would also detach, but this thread goes back to the Go scheduler.
	defer func() { err = errors.Join(err, t.detach()) }()

	if err := unix.PtraceInterrupt(tid); err != nil {
		return err
	}
	if _, err := t.wait(threadStopTimeout); err != nil {
		return err
	}
	if err := unix.PtraceGetRegs(tid, &t.saved); err != nil {
		return err
	}
	if !t.blockedInSyscall() {
		return errThreadBusy
	}
	return t.preservingState(func() error { return fn(t) })
}

func (t *remoteThread) detach() error {
	err := unix.PtraceDetach(t.tid)
	if errors.Is(err, unix.ESRCH) {
		// Either the thread exited, or it did not stop in time and has to stop first.
		_ = unix.PtraceInterrupt(t.tid)
		if _, waitErr := t.wait(threadStopTimeout); waitErr != nil {
			return waitErr
		}
		err = unix.PtraceDetach(t.tid)
	}
	return err
}

func (t *remoteThread) blockedInSyscall() bool {
	code := -int64(t.saved.Rax)
	interrupted := code == int64(unix.EINTR) || (code >= errRestartSys && code <= errRestartBlock)
	if int64(t.saved.Orig_rax) < 0 || !interrupted {
		return false
	}
	instruction := make([]byte, len(syscallInstruction))
	_, err := t.memory.ReadAt(instruction, int64(t.syscallAddress()))
	return err == nil && string(instruction) == string(syscallInstruction)
}

func (t *remoteThread) syscallAddress() uint64 {
	return t.saved.Rip - uint64(len(syscallInstruction))
}

func (t *remoteThread) wait(timeout time.Duration) (unix.WaitStatus, error) {
	deadline := time.Now().Add(timeout)
	for {
		var status unix.WaitStatus
		waited, err := unix.Wait4(t.tid, &status, unix.WNOHANG|unix.WALL, nil)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return status, err
		case waited == t.tid && status.Stopped():
			return status, nil
		case waited == t.tid:
			return status, fmt.Errorf("thread %d exited", t.tid)
		case time.Now().After(deadline):
			return status, fmt.Errorf("thread %d did not stop in time", t.tid)
		}
		time.Sleep(threadPollDelay)
	}
}

// preservingState restores the registers and the signal mask after fn. Signals stay blocked
// meanwhile, so no handler of the application runs in the middle of a remote call.
func (t *remoteThread) preservingState(fn func() error) (err error) {
	extended := make([]byte, maxExtendedState)
	size, err := t.registerSet(unix.PTRACE_GETREGSET, extended)
	if err != nil {
		return fmt.Errorf("reading vector registers: %w", err)
	}
	var mask uint64
	if err := t.signalMask(unix.PTRACE_GETSIGMASK, &mask); err != nil {
		return fmt.Errorf("reading the signal mask: %w", err)
	}
	// A remote function returns to address 0, which has to raise SIGSEGV.
	blocked := ^uint64(0) &^ (1 << (uint(unix.SIGSEGV) - 1))
	if err := t.signalMask(unix.PTRACE_SETSIGMASK, &blocked); err != nil {
		return fmt.Errorf("blocking signals: %w", err)
	}

	defer func() {
		_, extendedErr := t.registerSet(unix.PTRACE_SETREGSET, extended[:size])
		err = errors.Join(err, extendedErr,
			unix.PtraceSetRegs(t.tid, &t.saved), t.signalMask(unix.PTRACE_SETSIGMASK, &mask))
	}()
	return fn()
}

func (t *remoteThread) registerSet(request int, data []byte) (int, error) {
	vector := unix.Iovec{Base: &data[0], Len: uint64(len(data))}
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(t.tid),
		unix.NT_X86_XSTATE, uintptr(unsafe.Pointer(&vector)), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(vector.Len), nil
}

func (t *remoteThread) signalMask(request int, mask *uint64) error {
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(t.tid),
		unsafe.Sizeof(*mask), uintptr(unsafe.Pointer(mask)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// store copies text and a terminating NUL to new memory that is never freed, because the
// interpreter reads it at some later time.
func (t *remoteThread) store(text string) (uint64, error) {
	data := append([]byte(text), 0)
	registers := t.saved
	registers.Rip = t.syscallAddress()
	registers.Rax = unix.SYS_MMAP
	registers.Orig_rax = ^uint64(0)
	registers.Rdi = 0
	registers.Rsi = uint64(len(data))
	registers.Rdx = unix.PROT_READ | unix.PROT_WRITE
	registers.R10 = unix.MAP_PRIVATE | unix.MAP_ANONYMOUS
	registers.R8 = ^uint64(0)
	registers.R9 = 0
	if err := unix.PtraceSetRegs(t.tid, &registers); err != nil {
		return 0, err
	}
	if err := unix.PtraceSingleStep(t.tid); err != nil {
		return 0, err
	}
	if _, err := t.wait(remoteCallTimeout); err != nil {
		return 0, err
	}
	if err := unix.PtraceGetRegs(t.tid, &registers); err != nil {
		return 0, err
	}
	if registers.Rip != t.saved.Rip || int64(registers.Rax) <= 0 {
		return 0, fmt.Errorf("allocating memory in the process failed: %w", unix.Errno(-int64(registers.Rax)))
	}
	_, err := t.memory.WriteAt(data, int64(registers.Rax))
	return registers.Rax, err
}

// interruptSyscall makes the system call that the thread waits in fail with EINTR, as it does when
// a signal arrives. The kernel would restart it otherwise.
func (t *remoteThread) interruptSyscall() {
	if code := -int64(t.saved.Rax); code >= errRestartSys && code <= errRestartNoHand {
		interrupted := -int64(unix.EINTR)
		t.saved.Rax = uint64(interrupted)
	}
}

// call runs a function with the System V calling convention.
func (t *remoteThread) call(function uint64, args ...uint64) (uint64, error) {
	registers := t.saved
	parameters := []*uint64{&registers.Rdi, &registers.Rsi, &registers.Rdx, &registers.Rcx}
	for i, arg := range args {
		*parameters[i] = arg
	}
	registers.Rsp = (t.saved.Rsp-redZoneSize)&^(stackAlignment-1) - returnAddressSize
	registers.Rip = function
	registers.Rax = 0
	registers.Orig_rax = ^uint64(0)
	returnAddress := binary.LittleEndian.AppendUint64(nil, 0)
	if _, err := t.memory.WriteAt(returnAddress, int64(registers.Rsp)); err != nil {
		return 0, err
	}
	if err := unix.PtraceSetRegs(t.tid, &registers); err != nil {
		return 0, err
	}
	if err := unix.PtraceCont(t.tid, 0); err != nil {
		return 0, err
	}
	status, err := t.wait(remoteCallTimeout)
	if err != nil {
		// Restoring the registers needs a stopped thread.
		_ = unix.PtraceInterrupt(t.tid)
		_, stopErr := t.wait(threadStopTimeout)
		return 0, errors.Join(err, stopErr)
	}
	if err := unix.PtraceGetRegs(t.tid, &registers); err != nil {
		return 0, err
	}
	if status.StopSignal() != unix.SIGSEGV || registers.Rip != 0 {
		return 0, fmt.Errorf("remote function stopped with %v at %#x", status.StopSignal(), registers.Rip)
	}
	return registers.Rax, nil
}
