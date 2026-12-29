// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseFlags(t *testing.T) {
	cfg, webAddress, err := parseFlags(nil)
	require.NoError(t, err)
	require.Equal(t, []string{defaultOBIURL}, cfg.OBIURLs)
	require.Empty(t, webAddress)

	cfg, webAddress, err = parseFlags([]string{"-kubernetes", "-obi-image", "obi:dev", "-ui", "127.0.0.1:8088"})
	require.NoError(t, err)
	require.Empty(t, cfg.OBIURLs)
	require.Equal(t, "127.0.0.1:8088", webAddress)
	require.Equal(t, "obi:dev", cfg.Kubernetes.OBIImage)

	_, _, err = parseFlags([]string{"-kubernetes", "-obi-url", defaultOBIURL})
	require.ErrorContains(t, err, "cannot be combined")
	_, _, err = parseFlags([]string{"-obi-image", "obi:dev"})
	require.ErrorContains(t, err, "need -kubernetes")
	cfg, _, err = parseFlags([]string{"-kubernetes", "-interpreter-agents"})
	require.NoError(t, err)
	require.True(t, cfg.Kubernetes.InterpreterAgents)
	require.False(t, cfg.AllowActions)
}
