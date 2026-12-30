// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obimcp // import "go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"

import (
	"context"
	"time"
)

// Many MCP clients give up on a tool call after 60 seconds.
const maxToolWait = 50 * time.Second

// poll repeats the attempt until it is done or fails. When the time is up, it returns the last value.
func poll[T any](ctx context.Context, limit, interval time.Duration, attempt func() (value T, done bool, err error)) (T, error) {
	deadline := time.Now().Add(limit)
	for {
		value, done, err := attempt()
		if err != nil || done || time.Now().Add(interval).After(deadline) {
			return value, err
		}
		select {
		case <-ctx.Done():
			return value, ctx.Err()
		case <-time.After(interval):
		}
	}
}
