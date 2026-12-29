// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agentctl // import "go.opentelemetry.io/obi/pkg/internal/agentctl"

import (
	"context"
	"errors"
	"io"
	"sync"
)

// Spans tracks the functions of one process that have a span.
type Spans struct {
	mu      sync.Mutex
	cookies map[string]uint64
}

// Attach asks the agent to report calls of a function, after register made OBI expect them. It
// replaces the prior span of the function.
func (s *Spans) Attach(ctx context.Context, target Target, name string, cookie uint64, register func() (io.Closer, error)) (io.Closer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	registration, err := register()
	if err != nil {
		return nil, err
	}
	prior := s.cookies[name]
	if _, err := target.Command(ctx, Request{Operation: Attach, Name: name, Cookie: cookie}); err != nil {
		_ = registration.Close()
		rollback := context.WithoutCancel(ctx)
		_, detachErr := target.Command(rollback, Request{Operation: Detach, Cookie: cookie})
		if prior != 0 {
			_, restoreErr := target.Command(rollback, Request{Operation: Attach, Name: name, Cookie: prior})
			err = errors.Join(err, restoreErr)
		}
		return nil, errors.Join(err, detachErr)
	}
	if s.cookies == nil {
		s.cookies = map[string]uint64{}
	}
	s.cookies[name] = cookie
	return &spanProbe{ctx: ctx, spans: s, target: target, cookie: cookie, name: name, registration: registration}, nil
}

// Active reports whether any function has a span.
func (s *Spans) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cookies) > 0
}

type spanProbe struct {
	ctx          context.Context
	spans        *Spans
	target       Target
	cookie       uint64
	name         string
	registration io.Closer
	once         sync.Once
	err          error
}

func (p *spanProbe) Invocations() (uint64, error) {
	return p.registration.(interface{ Invocations() (uint64, error) }).Invocations()
}

func (p *spanProbe) Close() error {
	p.spans.mu.Lock()
	defer p.spans.mu.Unlock()
	_, remoteErr := p.target.Command(context.WithoutCancel(p.ctx), Request{Operation: Detach, Cookie: p.cookie})
	if p.target.Gone() {
		remoteErr = nil
	}
	if remoteErr == nil && p.spans.cookies[p.name] == p.cookie {
		delete(p.spans.cookies, p.name)
	}
	p.once.Do(func() { p.err = p.registration.Close() })
	return errors.Join(remoteErr, p.err)
}
