// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import _ "embed"

//go:embed embedded/profiler_arm64.so
var agentProfiler []byte
