// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux || (!amd64 && !arm64)

package dotnet // import "go.opentelemetry.io/obi/pkg/internal/dotnet"

import (
	"context"
	"errors"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

func LoadAgent(context.Context, app.PID, uint64, string, []byte) error {
	return errors.New("the .NET agent requires Linux on amd64 or arm64")
}
