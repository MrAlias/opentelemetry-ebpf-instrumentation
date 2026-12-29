// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/procfs"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

const (
	busyRetryDelay = 10 * time.Millisecond
	threadWait     = 200 * time.Millisecond
	// How long an interpreter can take to run scheduled code before OBI wakes its main thread.
	idleWait = time.Second
	// A Ruby thread runs the agent only once it wakes up, so try a few of them.
	maxThreads = 8
)

// inject makes the interpreter evaluate code the next time it can, and calls ready after each
// attempt until it reports that the code ran.
func (l *language) inject(pid app.PID, code string, deadline time.Time, ready func(until time.Time) bool) error {
	symbols, err := l.symbols(pid)
	if err != nil {
		return err
	}
	var address uint64
	schedule := func(thread *remoteThread) (err error) {
		if address == 0 {
			if address, err = thread.store(code); err != nil {
				return err
			}
		}
		return l.schedule(thread, symbols, address)
	}

	wanted := 1
	if l.perThread {
		wanted = maxThreads
	}
	scheduled := map[int]bool{}
	woken := false
	idleAt := time.Now().Add(idleWait)
	for time.Now().Before(deadline) {
		threads, err := threadsOf(pid)
		if err != nil {
			return err
		}
		for _, tid := range threads {
			if scheduled[tid] || len(scheduled) == wanted {
				continue
			}
			err := withThread(int(pid), tid, schedule)
			if errors.Is(err, errThreadBusy) || errors.Is(err, syscall.ESRCH) {
				continue // busy, or the thread exited meanwhile
			}
			if err != nil {
				return err
			}
			scheduled[tid] = true
			if ready(time.Now().Add(threadWait)) {
				return nil
			}
		}
		if len(scheduled) > 0 && ready(time.Now().Add(threadWait)) {
			return nil
		}
		if len(scheduled) > 0 && !woken && time.Now().After(idleAt) {
			err := withThread(int(pid), int(pid), func(thread *remoteThread) error { return l.wake(thread, symbols, code) })
			if err != nil && !errors.Is(err, errThreadBusy) {
				return err
			}
			woken = err == nil
		}
		time.Sleep(busyRetryDelay)
	}
	if len(scheduled) == 0 {
		return errors.New("every thread is busy, so OBI could not load its agent; try again when the process is less busy")
	}
	return fmt.Errorf("the process has not run any %s code since OBI scheduled its agent, so the agent did not start yet", l.name)
}

// threadsOf lists the threads of a process, the main one first.
func threadsOf(pid app.PID) ([]int, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil, err
	}
	threads := make([]int, 0, len(entries))
	for _, entry := range entries {
		if tid, err := strconv.Atoi(entry.Name()); err == nil {
			threads = append(threads, tid)
		}
	}
	slices.Sort(threads)
	if main := slices.Index(threads, int(pid)); main > 0 {
		threads = slices.Insert(slices.Delete(threads, main, main+1), 0, int(pid))
	}
	return threads, nil
}

// symbols returns the addresses of the functions that the interpreter exports.
func (l *language) symbols(pid app.PID) (map[string]uint64, error) {
	maps, err := procs.FindLibMaps(pid)
	if err != nil {
		return nil, err
	}
	executable, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, mapping := range maps {
		path := mapping.Pathname
		isLibrary := strings.HasPrefix(filepath.Base(path), l.library)
		if seen[path] || (path != executable && !isLibrary) {
			continue
		}
		seen[path] = true
		found, err := exportedSymbols(pid, mapping, maps)
		if err != nil {
			return nil, fmt.Errorf("reading the symbols of %s: %w", path, err)
		}
		if found[l.requires] != 0 {
			return found, nil
		}
	}
	return nil, fmt.Errorf("the process does not run %s or newer", l.oldest)
}

func exportedSymbols(pid app.PID, mapping *procfs.ProcMap, maps []*procfs.ProcMap) (map[string]uint64, error) {
	// The mapped file works even when it was replaced on disk, but opening it needs more capabilities.
	file, err := elf.Open(fmt.Sprintf("/proc/%d/map_files/%x-%x", pid, mapping.StartAddr, mapping.EndAddr))
	if err != nil {
		file, err = elf.Open(fmt.Sprintf("/proc/%d/root%s", pid, mapping.Pathname))
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	bias, err := procs.FindMappingLoadBias(maps, file.Progs, mapping.Dev, mapping.Inode)
	if err != nil {
		return nil, err
	}
	symbols, err := file.DynamicSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}
	addresses := map[string]uint64{}
	for _, symbol := range symbols {
		if symbol.Section != elf.SHN_UNDEF && elf.ST_TYPE(symbol.Info) == elf.STT_FUNC {
			addresses[symbol.Name] = bias + symbol.Value
		}
	}
	return addresses, nil
}
