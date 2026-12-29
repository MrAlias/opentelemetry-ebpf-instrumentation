// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package interpreter changes how functions of Python and Ruby processes execute. It loads an
// agent into the interpreter the first time that a process needs one.
package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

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
)

// Tracer attaches spans to the native code of the interpreter.
type Tracer interface {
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
		ctx: ctx, timeout: cfg.RequestTimeout, enabled: cfg.AllowActions && cfg.InterpreterAgents,
		targets: map[app.PID]*Target{},
	}
}

// Supports reports whether actions on a process need an agent of this package.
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
	t.endpoint = "obi-actions-" + rand.Text()
	r.targets[pid] = t
	return t
}

func (r *Registry) Remove(pid app.PID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.targets, pid)
}

// Target is a Python or Ruby process. Its spans cover only the native code of the interpreter.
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

	retryMu sync.Mutex
	retryAt time.Time
}

// ResolveLiveSymbols lists the functions of the application. Patterns of span rules match
// native functions instead, and never load the agent.
func (t *Target) ResolveLiveSymbols(pid app.PID, pattern string) ([]string, error) {
	if !t.enabled || pattern != allSymbols {
		return t.Tracer.ResolveLiveSymbols(pid, pattern)
	}
	return t.Command(t.ctx, agentctl.Request{Operation: agentctl.List})
}

func (t *Target) AttachLiveSpan(pid app.PID, ns uint32, span *config.CustomSpanSpec, cookie uint64, id string, generation uint64) (io.Closer, error) {
	link, err := t.Tracer.AttachLiveSpan(pid, ns, span, cookie, id, generation)
	if err != nil {
		return nil, fmt.Errorf("%s functions support actions but not spans: %w", t.language.name, err)
	}
	return link, nil
}

// AttachLiveAction changes how a function executes until the returned closer is
// closed, the action expires, or OBI stops renewing it.
func (t *Target) AttachLiveAction(_ app.PID, action *config.DynamicActionSpec, expires time.Time) (io.Closer, error) {
	attached, err := agentctl.AttachAction(t.ctx, t, action, expires)
	if err != nil {
		if t.enabled {
			t.retryMu.Lock()
			t.retryAt = time.Now().Add(attachRetryDelay)
			t.retryMu.Unlock()
		}
		return nil, err
	}
	return attached, nil
}

// LiveSymbolsChanged asks for another attempt some time after an action could not be attached.
func (t *Target) LiveSymbolsChanged() bool {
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
		return nil, fmt.Errorf("changing %s functions requires dynamic_instrumentation.interpreter_agents: true", t.language.name)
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
	deadline, _ := ctx.Deadline()
	t.injectErr = t.language.inject(t.pid, t.language.source(t.endpoint, t.token[:]), deadline, func(until time.Time) bool {
		return t.awaitAgent(ctx, until)
	})
	if t.injectErr == nil {
		slog.Info("loaded the OBI agent into an interpreter", "pid", t.pid, "language", t.language.name)
	}
	return t.injectErr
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
