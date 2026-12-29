// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package interpreter records and changes how functions of Python, Ruby and .NET processes execute. It
// loads an agent into the runtime the first time that a process needs one.
package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gobwas/glob"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/agentctl"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

const (
	// After a failure, wait before stopping threads of the process again.
	reinjectDelay = 30 * time.Second
	// Modules can load after a rule was applied, so failed attachments are retried.
	attachRetryDelay = 5 * time.Second
	readyPollDelay   = 20 * time.Millisecond
	allSymbols       = "*"
	// The agents pause spans that OBI has not asked for in 30 seconds.
	heartbeatInterval = 5 * time.Second
)

// Tracer receives the spans of the agent, and attaches others to the native code of the interpreter.
type Tracer interface {
	RegisterNodeSpan(app.PID, *config.CustomSpanSpec, uint64, string, uint64) (io.Closer, error)
	AttachLiveSpan(app.PID, uint32, *config.CustomSpanSpec, uint64, string, uint64) (io.Closer, error)
	ResolveLiveSymbols(app.PID, string) ([]string, error)
}

type Registry struct {
	ctx     context.Context
	timeout time.Duration
	enabled bool
	mu      sync.Mutex
	targets map[app.PID]*Target
}

func NewRegistry(ctx context.Context, cfg config.DynamicInstrumentationConfig) *Registry {
	return &Registry{
		ctx: ctx, timeout: cfg.RequestTimeout, enabled: cfg.InterpreterAgents,
		targets: map[app.PID]*Target{},
	}
}

// Supports reports whether functions of a process need an agent of this package.
func Supports(kind svc.InstrumentableType) bool { return languages[kind] != nil }

func (r *Registry) Target(pid app.PID, kind svc.InstrumentableType, tracer Tracer) *Target {
	r.mu.Lock()
	defer r.mu.Unlock()
	start, _ := procs.StartTime(pid)
	if prior := r.targets[pid]; prior != nil && prior.start == start && prior.Tracer == tracer {
		return prior
	}
	t := &Target{Tracer: tracer, ctx: r.ctx, timeout: r.timeout, enabled: r.enabled, pid: pid, start: start, language: languages[kind]}
	_, _ = rand.Read(t.session[:])
	_, _ = rand.Read(t.token[:])
	t.endpoint = "obi-agent-" + rand.Text()
	r.targets[pid] = t
	return t
}

func (r *Registry) Remove(pid app.PID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.targets, pid)
}

// Target is a Python, Ruby or .NET process.
type Target struct {
	Tracer
	ctx            context.Context
	timeout        time.Duration
	enabled        bool
	pid            app.PID
	start          uint64
	language       *language
	endpoint       string
	token, session [16]byte

	mu        sync.Mutex
	claimed   bool
	injected  time.Time
	injectErr error

	spans     agentctl.Spans
	heartbeat sync.Once
	// watching is set once a rule has a pattern, which can match functions of code that loads later.
	watching, changed atomic.Bool

	retryMu sync.Mutex
	retryAt time.Time
}

// ResolveLiveSymbols lists functions of the application. A pattern that matches none can still
// match native functions of the interpreter.
func (t *Target) ResolveLiveSymbols(pid app.PID, pattern string) ([]string, error) {
	if !t.enabled {
		return t.Tracer.ResolveLiveSymbols(pid, pattern)
	}
	matcher, err := glob.Compile(pattern)
	if err != nil {
		return nil, err
	}
	names, err := t.Command(t.ctx, agentctl.Request{Operation: agentctl.List})
	if err != nil {
		t.retryLater()
		return nil, err
	}
	if pattern == allSymbols {
		return names, nil
	}
	t.watching.Store(true)
	t.keepAlive()
	matched := slices.DeleteFunc(names, func(name string) bool { return name != pattern && !matcher.Match(name) })
	if len(matched) > 0 {
		return matched, nil
	}
	if native, err := t.Tracer.ResolveLiveSymbols(pid, pattern); err == nil {
		return native, nil
	}
	return nil, fmt.Errorf("no loaded %s function matches %q", t.language.name, pattern)
}

func (t *Target) AttachLiveSpan(pid app.PID, ns uint32, span *config.CustomSpanSpec, cookie uint64, id string, generation uint64) (io.Closer, error) {
	// Unlike functions of the application, native ones have no module or class in their name.
	if !span.IsFunctionSpan() || !strings.ContainsAny(span.FunctionSymbol(), ".#") {
		return t.Tracer.AttachLiveSpan(pid, ns, span, cookie, id, generation)
	}
	for _, attr := range span.Attrs {
		if !attr.Type.IsString() {
			return nil, fmt.Errorf("%s arguments are captured as strings", t.language.name)
		}
	}
	attached, err := t.spans.Attach(t.ctx, t, span.FunctionSymbol(), cookie, func() (io.Closer, error) {
		return t.RegisterNodeSpan(pid, span, cookie, id, generation)
	})
	if err != nil {
		t.retryLater()
		return nil, err
	}
	t.keepAlive()
	return attached, nil
}

// keepAlive tells the agent that OBI still wants its spans, and notices when code loads.
func (t *Target) keepAlive() {
	t.heartbeat.Do(func() { go t.sendHeartbeats() })
}

func (t *Target) sendHeartbeats() {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	var loaded string
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
		}
		if t.Gone() {
			return
		}
		if !t.spans.Active() && !t.watching.Load() {
			continue
		}
		reply, err := t.Command(t.ctx, agentctl.Request{Operation: agentctl.Heartbeat})
		if err != nil || len(reply) != 1 {
			continue
		}
		if loaded != "" && loaded != reply[0] && t.watching.Load() {
			t.changed.Store(true)
		}
		loaded = reply[0]
	}
}

// AttachLiveAction changes how a function executes until the returned closer is
// closed, the action expires, or OBI stops renewing it.
func (t *Target) AttachLiveAction(_ app.PID, action *config.DynamicActionSpec, expires time.Time) (io.Closer, error) {
	attached, err := agentctl.AttachAction(t.ctx, t, action, expires)
	if err != nil {
		t.retryLater()
		return nil, err
	}
	return attached, nil
}

func (t *Target) retryLater() {
	if !t.enabled {
		return
	}
	t.retryMu.Lock()
	defer t.retryMu.Unlock()
	t.retryAt = time.Now().Add(attachRetryDelay)
}

// LiveSymbolsChanged reports that the process loaded code, or that it is time to retry a failure.
func (t *Target) LiveSymbolsChanged() bool {
	if t.changed.Swap(false) {
		return true
	}
	t.retryMu.Lock()
	defer t.retryMu.Unlock()
	if t.retryAt.IsZero() || time.Now().Before(t.retryAt) {
		return false
	}
	t.retryAt = time.Time{}
	return true
}

func (t *Target) ResolveLiveSignature(_ app.PID, function string) (config.DynamicFunctionSignature, error) {
	return agentctl.Describe(t.ctx, t, function)
}

// Gone reports whether the process exited, even if another one has its PID now.
func (t *Target) Gone() bool {
	start, err := procs.StartTime(t.pid)
	return errors.Is(err, os.ErrNotExist) || (err == nil && start != t.start)
}

// Command sends a request to the agent, and loads the agent first when it is not there.
func (t *Target) Command(parent context.Context, request agentctl.Request) ([]string, error) {
	if !t.enabled {
		return nil, fmt.Errorf("%s functions require dynamic_instrumentation.interpreter_agents: true", t.language.name)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	start, err := procs.StartTime(t.pid)
	if err != nil {
		return nil, err
	}
	if start != t.start {
		return nil, errors.New("target process identity changed")
	}
	ctx, cancel := context.WithTimeout(parent, t.timeout)
	defer cancel()
	if err := t.ensureAgent(ctx); err != nil {
		return nil, err
	}
	return t.exchange(ctx, request)
}

func (t *Target) exchange(ctx context.Context, request agentctl.Request) ([]string, error) {
	return agentctl.ExchangeAt(ctx, t.pid, "unix", "@"+t.endpoint, t.token, t.session, request)
}

func (t *Target) claim(ctx context.Context) error {
	_, err := t.exchange(ctx, agentctl.Request{Operation: agentctl.Claim})
	t.claimed = err == nil
	return err
}

func (t *Target) ensureAgent(ctx context.Context) error {
	if t.claimed {
		return nil
	}
	if !t.injected.IsZero() {
		// The agent can start long after it was scheduled, when an idle process wakes up.
		err := t.claim(ctx)
		if err == nil || !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		if time.Since(t.injected) < reinjectDelay {
			return t.injectErr
		}
	}
	t.injected = time.Now()
	t.injectErr = t.loadAgent(ctx)
	if t.injectErr == nil {
		slog.Info("loaded the OBI agent into a process", "pid", t.pid, "language", t.language.name)
	}
	return t.injectErr
}

func (t *Target) loadAgent(ctx context.Context) error {
	deadline, _ := ctx.Deadline()
	if t.language.load != nil {
		if err := t.language.load(ctx, t.pid, t.start, t.endpoint, t.token[:]); err != nil {
			return err
		}
		return t.claim(ctx)
	}
	return t.language.inject(t.pid, t.language.source(t.endpoint, t.token[:]), deadline, func(until time.Time) bool {
		return t.awaitAgent(ctx, until)
	})
}

func (t *Target) awaitAgent(ctx context.Context, until time.Time) bool {
	for {
		if t.claim(ctx) == nil {
			return true
		}
		if ctx.Err() != nil || time.Now().After(until) {
			return false
		}
		time.Sleep(readyPollDelay)
	}
}
