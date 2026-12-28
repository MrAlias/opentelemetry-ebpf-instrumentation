// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command obi-mcp lets AI agents drive OBI dynamic instrumentation over the Model Context Protocol.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"go.opentelemetry.io/obi/cmd/obi-mcp/internal/obimcp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "obi-mcp:", err)
		os.Exit(1)
	}
}

func run() error {
	obiURLs := flag.String("obi-url", "http://127.0.0.1:8089", "comma-separated base URLs of OBI dynamic instrumentation APIs, one per node")
	tempoURL := flag.String("tempo-url", "", "base URL of the Grafana Tempo query API; empty disables the trace tools")
	includeValues := flag.Bool("include-values", false, "return captured function arguments and results, which can hold sensitive data")
	flag.Parse()

	server, err := obimcp.NewServer(obimcp.Config{
		OBIURLs: strings.Split(*obiURLs, ","), TempoURL: *tempoURL, IncludeValues: *includeValues,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = server.Run(ctx, &mcp.StdioTransport{})
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
