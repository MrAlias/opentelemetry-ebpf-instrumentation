// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package javaagent

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/config"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/agentctl"
)

// The target prints how to reach its agent, which OBI otherwise learns through BPF.
const javaActionTargetSource = `
import java.lang.reflect.Field;
import java.net.ServerSocket;
import java.util.Scanner;
public class ActionTarget {
 public static long discount(String coupon, long total) { return total * 8 / 10; }
 static Object field(Object owner, Class<?> type, String name) throws Exception {
  Field field = type.getDeclaredField(name); field.setAccessible(true); return field.get(owner);
 }
 public static void main(String[] args) throws Exception {
  Class<?> type = Class.forName("io.opentelemetry.obi.java.dynamic.DynamicControl");
  Object control = field(null, type, "instance");
  StringBuilder text = new StringBuilder(String.format("%08x", ((ServerSocket) field(control, type, "server")).getLocalPort()));
  for (byte value : (byte[]) field(control, type, "token")) text.append(String.format("%02x", value));
  System.out.println(text);
  Scanner input = new Scanner(System.in);
  while (input.hasNext()) {
   String result;
   try { result = String.valueOf(discount(input.next(), input.nextLong())); }
   catch (IllegalStateException error) { result = error.getMessage(); }
   System.out.println(result);
  }
 }
}
`

func TestJavaActions(t *testing.T) {
	jar := os.Getenv("OBI_JAVA_AGENT_JAR")
	if jar == "" {
		t.Skip("set OBI_JAVA_AGENT_JAR to the built agent")
	}
	directory := t.TempDir()
	source := filepath.Join(directory, "ActionTarget.java")
	require.NoError(t, os.WriteFile(source, []byte(javaActionTargetSource), 0o600))
	out, err := exec.CommandContext(t.Context(), "javac", source).CombinedOutput()
	require.NoError(t, err, string(out))
	cmd := exec.CommandContext(t.Context(), "java", "-javaagent:"+jar+"=dynamicInstrumentation=true", "-cp", directory, "ActionTarget")
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	output, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	lines := bufio.NewScanner(output)
	require.True(t, lines.Scan())
	endpoint, err := hex.DecodeString(lines.Text())
	require.NoError(t, err)

	pid := app.PID(cmd.Process.Pid)
	record := make([]byte, 40)
	binary.LittleEndian.PutUint32(record[4:], uint32(pid))
	binary.LittleEndian.PutUint32(record[8:], binary.BigEndian.Uint32(endpoint))
	copy(record[16:], endpoint[4:])
	record[32] = 1
	registry := NewDynamicRegistry(t.Context(), config.DefaultDynamicInstrumentationConfig(), ebpfcommon.NewEBPFEventContext())
	target := registry.Target(pid, nil)
	require.NoError(t, registry.handleReady(&ringbuf.Record{RawSample: record}))

	discount := func(arguments string) string {
		_, err := io.WriteString(input, arguments+"\n")
		require.NoError(t, err)
		require.True(t, lines.Scan())
		return lines.Text()
	}
	attach := func(action config.DynamicActionSpec) *agentctl.Action {
		action.Name, action.Function = "test", "ActionTarget.discount"
		require.NoError(t, action.Validate())
		attached, err := target.AttachLiveAction(pid, &action, time.Now().Add(time.Minute))
		require.NoError(t, err)
		return attached.(*agentctl.Action)
	}

	signature, err := target.ResolveLiveSignature(pid, "ActionTarget.discount")
	require.NoError(t, err)
	require.Empty(t, signature.ActionError)
	require.Equal(t, config.DynamicFunctionValue{Name: "arg1", Type: "long", Kind: config.DynamicValueInt, Bits: 64}, signature.Args[1])
	require.Equal(t, config.DynamicFunctionValue{Name: "return0", Type: "long", Kind: config.DynamicValueInt, Bits: 64}, signature.Results[0])

	skip := attach(config.DynamicActionSpec{
		When: []config.DynamicActionCondition{{Arg: "arg0", Value: "FROG20"}},
		Skip: &config.DynamicActionSkip{Returns: []string{"arg1"}},
	})
	require.Equal(t, "500", discount("FROG20 500"))
	require.Equal(t, "400", discount("OTHER 500"))
	calls, matched, err := skip.Counts()
	require.NoError(t, err)
	require.Equal(t, []uint64{2, 1}, []uint64{calls, matched})
	require.NoError(t, skip.Close())
	require.Equal(t, "400", discount("FROG20 500"))

	replace := attach(config.DynamicActionSpec{SetArgs: map[string]string{"arg1": "10"}})
	require.Equal(t, "8", discount("OTHER 500"))
	require.NoError(t, replace.Close())

	fail := attach(config.DynamicActionSpec{Skip: &config.DynamicActionSkip{Error: "coupons are disabled"}})
	require.Equal(t, "coupons are disabled", discount("OTHER 500"))
	require.NoError(t, fail.Close())

	invalid := config.DynamicActionSpec{Function: "ActionTarget.discount", Skip: &config.DynamicActionSkip{Returns: []string{strings.Repeat("9", 30)}}}
	_, err = target.AttachLiveAction(pid, &invalid, time.Now().Add(time.Minute))
	require.ErrorContains(t, err, "is not a valid Long")
	require.Equal(t, "400", discount("FROG20 500"))
}
