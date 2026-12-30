// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/config"
)

func (f *nativeFixture) requireCapture(part, expected string) {
	f.t.Helper()
	compiled, slots := f.function(part).capture("amd64")
	var text []string
	for _, slot := range slots {
		spec := compiled.Spec.Args[slot.ArgIdx]
		if slot.Return {
			spec = compiled.Spec.ReturnArgs[slot.ArgIdx]
		}
		text = append(text, fmt.Sprintf("%s:%s@%d", slot.Name, slot.Type, spec.RegOff))
		if spec.ArgType == obiUSDTArgGoString {
			text[len(text)-1] += fmt.Sprintf(",%d", spec.ValOff)
		}
	}
	require.Equal(f.t, expected, strings.Join(text, " "), part)
}

// The offsets are those of pt_regs: AX 80, CX 88, DX 96, SI 104, DI 112.
func TestNativeSpanCapture(t *testing.T) {
	t.Run("c", func(t *testing.T) {
		forEachNativeFixture(t, cCompilers, func(f *nativeFixture) {
			f.requireCapture("discount", "arg0:string@112 arg1:i64@104 return0:i64@80")
			f.requireCapture("fetch", "arg0:i32@112 arg2:u8@104 arg3:u8@96 arg4:u32@88 return0:i32@80")
			f.requireCapture("lookup", "arg0:string@112 arg1:string@104 return0:string@80")
			f.requireCapture("fill", "arg1:string@104 return0:string@80")
			f.requireCapture("after_struct", "return0:i64@80")
			f.requireCapture("inlined", "arg0:i64@112 return0:i64@80")
		})
	})
	t.Run("cpp", func(t *testing.T) {
		forEachNativeFixture(t, cppCompilers, func(f *nativeFixture) {
			f.requireCapture("4Cart8discount", "arg1:string@104 arg2:i64@96 return0:i64@80")
			f.requireCapture("4Cart7allowed", "arg1:string@104 arg2:i32@96 return0:u8@80")
			f.requireCapture("4Cart8describe", "arg1:i32@96 return0:string@80")
			f.requireCapture("shop6prefix", "arg0:string@104,112 arg1:i64@96 return0:string@96,80")
		})
	})
	t.Run("rust", func(t *testing.T) {
		forEachNativeFixture(t, rustCompilers, func(f *nativeFixture) {
			f.requireCapture("4Cart8discount", "arg1:string@104,96 arg2:i64@88 return0:i64@80")
			f.requireCapture("fixture5label", "arg0:string@112,104 arg1:string@96,88 return0:string@80,96")
			f.requireCapture("fixture6suffix", "arg0:string@104 arg1:u64@96")
			f.requireCapture("fixture6choose", "arg1:u8@104 return0:u8@80")
		})
	})
}

func TestNativeSpanCaptureNeedsDebugInformation(t *testing.T) {
	forEachNativeFixture(t, []nativeCompiler{{"gcc", "fixture.c", []string{"-O2"}}}, func(f *nativeFixture) {
		cache := NewSymbolCache(config.DynamicInstrumentationConfig{})
		_, _, err := cache.nativeSpanCapture(f.path, f.ef, "discount", f.symbols["discount"], "amd64")
		require.ErrorContains(f.t, err, "no debug information")
	})
}

func TestNativeSpanCaptureReusesDebugInformation(t *testing.T) {
	forEachNativeFixture(t, cCompilers[:1], func(f *nativeFixture) {
		cache := NewSymbolCache(config.DynamicInstrumentationConfig{})
		capture := func(function string) *nativeDebugInfo {
			_, slots, err := cache.nativeSpanCapture(f.path, f.ef, function, f.symbols[function], "amd64")
			require.NoError(f.t, err)
			require.NotEmpty(f.t, slots)
			return cache.debugInfo.info
		}
		first := capture("discount")
		require.Same(f.t, first, capture("lookup"))
		cache.debugInfo.drop()
		require.NotSame(f.t, first, capture("lookup"))
	})
}
