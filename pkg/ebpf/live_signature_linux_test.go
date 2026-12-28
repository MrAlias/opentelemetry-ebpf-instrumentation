// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/config"
)

func TestDescribeFunction(t *testing.T) {
	ef := actionFixtureELF(t)

	discount := describeFunction(ef, "main.discount")
	require.Regexp(t, `^main\.go:\d+$`, discount.Source)
	require.Empty(t, discount.ActionError)
	require.Equal(t, []config.DynamicFunctionValue{
		{Name: "arg0", Parameter: "code", Type: "string", Kind: config.DynamicValueString, Bits: 128},
		{Name: "arg1", Parameter: "subtotal", Type: "int64", Kind: config.DynamicValueInt, Bits: 64},
	}, discount.Args)
	require.Equal(t, []config.DynamicFunctionValue{
		{Name: "return0", Type: "int64", Kind: config.DynamicValueInt, Bits: 64},
	}, discount.Results)

	fetch := describeFunction(ef, "main.fetch")
	require.Empty(t, fetch.Args[1].Parameter, "blank parameters have no name")
	require.Equal(t, 32, fetch.Args[0].Bits)
	require.Equal(t, "error", fetch.Results[2].Type)
	require.Equal(t, config.DynamicValueNilable, fetch.Results[2].Kind)

	require.Contains(t, describeFunction(ef, "main.inlined").ActionError, "inlined")
}

func TestDescribeFunctionWithoutDebugInformation(t *testing.T) {
	signature := describeFunction(actionFixtureELF(t, "-ldflags=-s -w"), "main.discount")
	require.NotEmpty(t, signature.ActionError)
	require.NotNil(t, signature.Args)
	require.Empty(t, signature.Args)
}

// The numbering has to agree with what actions accept, with or without the receiver.
func TestDescribeMethodMatchesActionArguments(t *testing.T) {
	ef := actionFixtureELF(t)
	const method = "main.(*store).Add"
	registers, err := resolveActionSignature(ef, method)
	require.NoError(t, err)
	described := describeFunction(ef, method)
	require.Len(t, described.Args, len(registers.args))
	require.Equal(t, "n", described.Args[len(described.Args)-1].Parameter)
}
