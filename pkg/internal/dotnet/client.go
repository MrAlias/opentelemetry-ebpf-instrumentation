// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
)

const (
	ipcCommandSetProcess   uint8 = 0x04
	ipcCommandProcessInfo2 uint8 = 0x04
)

// queryProcessInfo2 queries a runtime's diagnostic socket for its process identity.
// The caller bounds the operation with a context deadline.
func queryProcessInfo2(ctx context.Context, socketPath string) (processInfo, error) {
	payload, err := requestIPC(ctx, socketPath, ipcCommandSetProcess, ipcCommandProcessInfo2, nil)
	if err != nil {
		return processInfo{}, fmt.Errorf("requesting ProcessInfo2: %w", err)
	}
	return decodeProcessInfo2(payload)
}

// requestIPC sends one command and returns the payload of the response.
func requestIPC(ctx context.Context, socketPath string, commandSet, commandID uint8, payload []byte) ([]byte, error) {
	request, err := encodeIPCMessage(commandSet, commandID, payload)
	if err != nil {
		return nil, err
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("connecting to diagnostic socket: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	_, err = io.Copy(conn, bytes.NewReader(request))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}

	response, err := readIPCResponse(conn)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	return response, nil
}
