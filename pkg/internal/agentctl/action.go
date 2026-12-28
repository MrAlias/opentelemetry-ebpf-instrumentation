// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agentctl // import "go.opentelemetry.io/obi/pkg/internal/agentctl"

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/obi/pkg/config"
)

const (
	// The agents stop an action that OBI has not renewed for 30 seconds.
	actionRenewInterval = 5 * time.Second
	actionCountTimeout  = time.Second
)

var actionCookies atomic.Uint64

// Target sends commands to the agent of one process.
type Target interface {
	Command(ctx context.Context, request Request) ([]string, error)
	// Gone reports whether the process exited, which also removes its actions.
	Gone() bool
}

// Action is an action that the agent of a process carries out. The agent stops it
// when it expires, and when OBI no longer renews it.
type Action struct {
	target Target
	cookie uint64
	cancel context.CancelFunc
	done   chan struct{}

	mu             sync.Mutex
	calls, matched uint64
}

func AttachAction(ctx context.Context, target Target, action *config.DynamicActionSpec, expires time.Time) (*Action, error) {
	attached := &Action{target: target, cookie: actionCookies.Add(1), done: make(chan struct{})}
	_, err := target.Command(ctx, Request{
		Operation: Act, Name: action.Function, Cookie: attached.cookie, Definition: encodeAction(action, time.Until(expires)),
	})
	if err != nil {
		// The agent may have attached it before the connection failed.
		_, _ = target.Command(context.WithoutCancel(ctx), Request{Operation: DetachAction, Cookie: attached.cookie})
		return nil, err
	}
	ctx, attached.cancel = context.WithCancel(ctx)
	go attached.keepAlive(ctx, action.Name)
	return attached, nil
}

func (a *Action) keepAlive(ctx context.Context, name string) {
	defer close(a.done)
	ticker := time.NewTicker(actionRenewInterval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := a.renew(ctx)
		if err != nil && !failing && ctx.Err() == nil && !a.target.Gone() {
			slog.Warn("dynamic action could not be renewed and will stop", "action", name, "error", err)
		}
		failing = err != nil
	}
}

func (a *Action) renew(ctx context.Context) error {
	counts, err := a.target.Command(ctx, Request{Operation: RenewAction, Cookie: a.cookie})
	if err != nil {
		return err
	}
	if len(counts) != 2 {
		return fmt.Errorf("agent returned %d counters", len(counts))
	}
	calls, callsErr := strconv.ParseUint(counts[0], 10, 64)
	matched, matchedErr := strconv.ParseUint(counts[1], 10, 64)
	if err := errors.Join(callsErr, matchedErr); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls, a.matched = calls, matched
	return nil
}

// Counts returns the last known counters when the agent does not answer.
func (a *Action) Counts() (calls, matched uint64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), actionCountTimeout)
	defer cancel()
	if err = a.renew(ctx); a.target.Gone() {
		err = nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls, a.matched, err
}

func (a *Action) Close() error {
	a.cancel()
	<-a.done
	_, err := a.target.Command(context.Background(), Request{Operation: DetachAction, Cookie: a.cookie})
	if a.target.Gone() {
		return nil
	}
	return err
}

// encodeAction writes strings, which agents can read without a parser. Lists start
// with their number of strings.
func encodeAction(action *config.DynamicActionSpec, remaining time.Duration) []byte {
	mode := "set"
	var values []string
	for _, name := range slices.Sorted(maps.Keys(action.SetArgs)) {
		values = append(values, name, action.SetArgs[name])
	}
	if action.Skip != nil {
		mode, values = "skip", action.Skip.Returns
		if action.Skip.Error != "" {
			mode, values = "error", []string{action.Skip.Error}
		}
	}
	conditions := make([]string, 0, 3*len(action.When))
	for i := range action.When {
		condition := &action.When[i]
		conditions = append(conditions, condition.Arg, string(condition.Op.OrDefault()), condition.Value)
	}

	encoded := []string{strconv.FormatInt(remaining.Milliseconds(), 10), strconv.FormatBool(action.DryRun), mode}
	encoded = append(encoded, strconv.Itoa(len(conditions)))
	encoded = append(encoded, conditions...)
	encoded = append(encoded, strconv.Itoa(len(values)))
	encoded = append(encoded, values...)
	var buffer bytes.Buffer
	for _, text := range encoded {
		writeBytes(&buffer, []byte(text))
	}
	return buffer.Bytes()
}

func writeBytes(buffer *bytes.Buffer, data []byte) {
	_ = binary.Write(buffer, binary.BigEndian, uint32(len(data)))
	buffer.Write(data)
}

// Describe returns the signature of a function that the agent can change.
func Describe(ctx context.Context, target Target, function string) (config.DynamicFunctionSignature, error) {
	signature := config.DynamicFunctionSignature{
		Args: []config.DynamicFunctionValue{}, Results: []config.DynamicFunctionValue{}, CanFail: true,
	}
	fields, err := target.Command(ctx, Request{Operation: DescribeFunction, Name: function})
	if err != nil {
		signature.CanFail = false
		signature.ActionError = err.Error()
		return signature, nil
	}
	const valueFields = 4 // name, type, kind, bits
	if len(fields) == 0 || len(fields)%valueFields != 1 {
		return signature, errors.New("agent returned an invalid signature")
	}
	args, err := strconv.Atoi(fields[0])
	if err != nil {
		return signature, err
	}
	index := 0
	for value := range slices.Chunk(fields[1:], valueFields) {
		bits, err := strconv.Atoi(value[3])
		if err != nil {
			return signature, err
		}
		described := config.DynamicFunctionValue{
			Name: "arg" + strconv.Itoa(index), Parameter: value[0], Type: value[1],
			Kind: config.DynamicValueKind(value[2]), Bits: bits,
		}
		if index < args {
			signature.Args = append(signature.Args, described)
		} else {
			described.Name = "return" + strconv.Itoa(index-args)
			signature.Results = append(signature.Results, described)
		}
		index++
	}
	return signature, nil
}
