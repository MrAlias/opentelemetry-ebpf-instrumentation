// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseFlags(t *testing.T) {
	cfg, err := parseFlags(nil)
	require.NoError(t, err)
	require.Equal(t, []string{defaultOBIURL}, cfg.OBIURLs)

	cfg, err = parseFlags([]string{"-kubernetes", "-obi-image", "obi:dev"})
	require.NoError(t, err)
	require.Empty(t, cfg.OBIURLs)
	require.Equal(t, "obi:dev", cfg.Kubernetes.OBIImage)

	_, err = parseFlags([]string{"-kubernetes", "-obi-url", defaultOBIURL})
	require.ErrorContains(t, err, "cannot be combined")
	_, err = parseFlags([]string{"-obi-image", "obi:dev"})
	require.ErrorContains(t, err, "need -kubernetes")
}
