// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"debug/elf"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/dynaction"
)

func buildActionFixture(t *testing.T, flags ...string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "fixture")
	args := append([]string{"build", "-o", binary}, flags...)
	output, err := exec.Command("go", append(args, "./testdata/liveaction")...).CombinedOutput()
	require.NoError(t, err, string(output))
	return binary
}

func actionFixtureELF(t *testing.T, flags ...string) *elf.File {
	t.Helper()
	ef, err := elf.Open(buildActionFixture(t, flags...))
	require.NoError(t, err)
	t.Cleanup(func() { ef.Close() })
	return ef
}

func TestActionSkipReturnsArgument(t *testing.T) {
	signature, err := resolveActionSignature(actionFixtureELF(t), "main.discount")
	require.NoError(t, err)

	definition, err := signature.compile(&config.DynamicActionSpec{
		When: []config.DynamicActionCondition{
			{Arg: "arg0", Value: "FROG20"},
			{Arg: "arg1", Op: config.DynamicActionGreaterThan, Value: "-5"},
		},
		Skip: &config.DynamicActionSkip{Returns: []string{"arg1"}},
	})
	require.NoError(t, err)

	require.Equal(t, uint32(2), definition.ConditionCount)
	code := definition.Conditions[0]
	require.Equal(t, uint8(1), code.IsString)
	require.Equal(t, []uint8{0, 1, 6}, []uint8{code.Reg, code.LenReg, code.StringLen})
	require.Equal(t, uint64(0x3032474f5246), code.String[0], "little-endian FROG20")

	subtotal := definition.Conditions[1]
	negative := int64(-5)
	require.Equal(t, uint8(2), subtotal.Reg, "the string takes two registers")
	require.Equal(t, uint64(negative), subtotal.Value)
	require.Equal(t, uint8(1), subtotal.IsSigned)
	require.Equal(t, uint8(dynaction.BpfActionOperatorK_actionGreaterThan), subtotal.Op)

	require.Equal(t, uint32(1), definition.WriteCount)
	require.Equal(t, []uint8{0, 1, 2}, []uint8{definition.Writes[0].DstReg, definition.Writes[0].FromReg, definition.Writes[0].SrcReg})
}

func TestActionZeroResultsAndNarrowIntegers(t *testing.T) {
	signature, err := resolveActionSignature(actionFixtureELF(t), "main.fetch")
	require.NoError(t, err)

	definition, err := signature.compile(&config.DynamicActionSpec{
		When: []config.DynamicActionCondition{{Arg: "arg2", Value: "true"}, {Arg: "arg0", Value: "7"}},
		Skip: &config.DynamicActionSkip{Returns: []string{"", "7", "zero"}},
	})
	require.NoError(t, err)
	require.Equal(t, uint8(2), definition.Conditions[0].Reg, "blank parameters use a register")
	require.Equal(t, uint8(56), definition.Conditions[0].Bitshift)
	require.Equal(t, uint8(32), definition.Conditions[1].Bitshift)
	require.Equal(t, uint32(5), definition.WriteCount)
	require.Equal(t, uint8(2), definition.Writes[2].DstReg)
	require.Equal(t, uint64(7), definition.Writes[2].Value)
}

func TestActionRejectsUnsafeDefinitions(t *testing.T) {
	ef := actionFixtureELF(t)
	skip := func(returns ...string) config.DynamicActionSpec {
		return config.DynamicActionSpec{Skip: &config.DynamicActionSkip{Returns: returns}}
	}
	set := func(name, value string) config.DynamicActionSpec {
		return config.DynamicActionSpec{SetArgs: map[string]string{name: value}}
	}
	for name, test := range map[string]struct {
		function string
		action   config.DynamicActionSpec
		message  string
	}{
		"missing results":     {"main.discount", skip(), "has 0 values, the function has 1 results"},
		"wrong constant type": {"main.discount", skip("free"), "not a 64-bit integer"},
		"wrong argument type": {"main.discount", skip("arg0"), "has type string"},
		"unknown argument":    {"main.discount", skip("arg9"), "does not exist"},
		"string constant":     {"main.fetch", skip("rows", "0", "zero"), "only accepts"},
		"error constant":      {"main.fetch", skip("", "0", "timeout"), "only accepts"},
		"integer overflow":    {"main.fetch", set("arg0", "4294967296"), "not a 32-bit integer"},
		"argument swap": {"main.fetch", config.DynamicActionSpec{
			SetArgs: map[string]string{"arg1": "arg2", "arg2": "arg1"},
		}, "also replaced"},
		"floating-point result": {"main.ratio", skip("1"), "floating-point"},
		"floating-point arg":    {"main.ratio", set("arg0", "1"), "floating-point"},
	} {
		t.Run(name, func(t *testing.T) {
			signature, err := resolveActionSignature(ef, test.function)
			require.NoError(t, err)
			_, err = signature.compile(&test.action)
			require.ErrorContains(t, err, test.message)
		})
	}
}

func TestActionRejectsInlinedAndStrippedFunctions(t *testing.T) {
	_, err := resolveActionSignature(actionFixtureELF(t), "main.inlined")
	require.ErrorContains(t, err, "inlined")

	_, err = resolveActionSignature(actionFixtureELF(t, "-ldflags=-s -w"), "main.discount")
	require.Error(t, err)
}
