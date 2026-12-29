// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Command obi-mcp lets AI agents drive OBI dynamic instrumentation over the Model Context Protocol,
// and people through a web page.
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

const defaultOBIURL = "http://127.0.0.1:8089"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "obi-mcp:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, webAddress, err := parseFlags(os.Args[1:])
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if webAddress != "" {
		fmt.Fprintf(os.Stderr, "obi-mcp: open http://%s\n", webAddress)
		return obimcp.ServeWeb(ctx, cfg, webAddress)
	}
	server, err := obimcp.NewServer(cfg)
	if err != nil {
		return err
	}
	err = server.Run(ctx, &mcp.StdioTransport{})
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// parseFlags also returns the address of the web interface, which is empty to serve MCP.
func parseFlags(arguments []string) (obimcp.Config, string, error) {
	var cfg obimcp.Config
	cluster := obimcp.KubernetesConfig{ProfilerImage: obimcp.DefaultProfilerImage}
	clusterDefaults := cluster
	flags := flag.NewFlagSet("obi-mcp", flag.ExitOnError)
	obiURLs := flags.String("obi-url", "", "comma-separated base URLs of OBI dynamic instrumentation APIs (default "+defaultOBIURL+")")
	flags.StringVar(&cfg.TempoURL, "tempo-url", "", "base URL of the Grafana Tempo query API; without it the trace tools need an OBI that this server installed")
	flags.BoolVar(&cfg.IncludeValues, "include-values", false, "return captured function arguments and results, which can hold sensitive data")
	flags.BoolVar(&cfg.AllowActions, "allow-actions", false, "change how functions of a running service execute; OBI also needs dynamic_instrumentation.allow_actions")
	webAddress := flags.String("ui", "", "serve the web interface at this localhost address, such as 127.0.0.1:8088, instead of MCP")
	useKubernetes := flags.Bool("kubernetes", false, "find OBI on every node of a Kubernetes cluster instead of using -obi-url")
	flags.StringVar(&cluster.Context, "kube-context", "", "kubeconfig context (default the current context)")
	flags.StringVar(&cluster.Namespace, "obi-namespace", "", "namespace of the OBI pods (default obi-mcp)")
	flags.StringVar(&cluster.Selector, "obi-selector", "", "label selector of the OBI pods (default app.kubernetes.io/name=obi)")
	flags.StringVar(&cluster.ProfilerImage, "profiler-image", cluster.ProfilerImage, "OpenTelemetry eBPF profiler image that install_obi runs next to OBI to show CPU use; empty leaves it out")
	flags.StringVar(&cluster.OBIImage, "obi-image", "", "OBI image to install; enables the install_obi and uninstall_obi tools")
	flags.StringVar(&cluster.OTLPEndpoint, "otlp-endpoint", "", "OTLP gRPC endpoint for the traces of an installed OBI (default a temporary Tempo in the cluster)")
	flags.BoolVar(&cluster.InterpreterAgents, "interpreter-agents", false, "let an installed OBI load an agent into Python and Ruby processes, which -allow-actions needs to change them")
	if err := flags.Parse(arguments); err != nil {
		return cfg, *webAddress, err
	}

	if cluster.InterpreterAgents && !cfg.AllowActions {
		return cfg, *webAddress, errors.New("-interpreter-agents needs -allow-actions")
	}
	if *useKubernetes {
		if *obiURLs != "" {
			return cfg, *webAddress, errors.New("-kubernetes and -obi-url cannot be combined")
		}
		cfg.Kubernetes = &cluster
		return cfg, *webAddress, nil
	}
	if cluster != clusterDefaults {
		return cfg, *webAddress, errors.New("the cluster flags need -kubernetes")
	}
	if *obiURLs == "" {
		*obiURLs = defaultOBIURL
	}
	cfg.OBIURLs = strings.Split(*obiURLs, ",")
	return cfg, *webAddress, nil
}
