// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package interpreter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
)

type fakeTracer struct{ Tracer }

func (fakeTracer) RegisterNodeSpan(app.PID, *config.CustomSpanSpec, uint64, string, uint64) (io.Closer, error) {
	return io.NopCloser(nil), nil
}

// The parts of a message that the eBPF program reads.
const (
	cookieLength = 16
	keyLength    = 32
	traceLength  = 32
	spanLength   = 16
)

// message is what the agent tells OBI: s(tart), e(nd) or c(urrent).
type message struct {
	operation, cookie, key string
	trace, span, parent    string
	adopt                  bool
	Status                 int               `json:"status"`
	Attributes             map[string]string `json:"attrs"`
}

func (a *application) messages() []message { return a.recorded("recorded()") }

func (a *application) recorded(expression string) []message {
	var recorded []string
	require.NoError(a.t, json.Unmarshal([]byte(a.eval(expression)), &recorded))
	messages := make([]message, 0, len(recorded))
	for _, text := range recorded {
		m := message{operation: text[:1], cookie: text[1 : 1+cookieLength], key: text[1 : 1+keyLength]}
		rest := text[1+keyLength:]
		switch m.operation {
		case "s":
			m.trace, rest = rest[:traceLength], rest[traceLength:]
			m.span, rest = rest[:spanLength], rest[spanLength:]
			m.parent, rest = rest[:spanLength], rest[spanLength:]
			require.Len(a.t, rest, len("011"))
			m.adopt = rest[2] != '0'
		case "e":
			require.NoError(a.t, json.Unmarshal([]byte(rest), &m), rest)
		default:
			require.Empty(a.t, rest)
		}
		messages = append(messages, m)
	}
	return messages
}

func operations(messages []message) string {
	var text strings.Builder
	for _, m := range messages {
		text.WriteString(m.operation)
		text.WriteString(strings.TrimLeft(m.cookie, "0"))
		text.WriteByte(' ')
	}
	return strings.TrimSpace(text.String())
}

// attach adds spans with the cookies 1, 2 and so on.
func (a *application) attach(functions ...string) *Target {
	target := a.target()
	target.Tracer = fakeTracer{}
	for i, function := range functions {
		cookie := uint64(i + 1)
		span := &config.CustomSpanSpec{Name: function, On: config.CustomSpanTarget{FunctionSpan: function}}
		attached, err := target.AttachLiveSpan(a.pid, 0, span, cookie, "", 1)
		require.NoError(a.t, err)
		a.t.Cleanup(func() {
			require.NoError(a.t, attached.Close())
		})
	}
	return target
}

func checkNesting(a *application, call, failing string) {
	checkMessages(a, call, failing, "recorded()")
}

func checkMessages(a *application, call, failing, recorded string) {
	t := a.t
	require.Equal(t, "7", a.eval(call))
	messages := a.recorded(recorded)
	require.Equal(t, "s1 s2 e2 c1 e1 c", operations(messages))
	outer, inner := messages[0], messages[1]
	require.True(t, outer.adopt)
	require.Equal(t, strings.Repeat("0", spanLength), outer.parent)
	require.Equal(t, outer.trace, inner.trace)
	require.Equal(t, outer.span, inner.parent)
	require.Equal(t, map[string]string{"arg0": "2", "return0": "4"}, messages[2].Attributes)
	require.Equal(t, outer.key, messages[3].key)
	require.Equal(t, map[string]string{"arg0": "3", "arg1": "2", "return0": "7"}, messages[4].Attributes)

	require.Contains(t, a.eval(failing), "negative")
	messages = a.recorded(recorded)
	require.Equal(t, "s1 s2 e2 c1 e1 c", operations(messages))
	require.Equal(t, 2, messages[2].Status)
	require.Equal(t, map[string]string{"arg0": "-1", "exception.message": "negative"}, messages[2].Attributes)
	require.Equal(t, "negative", messages[4].Attributes["exception.message"])
}

// checkRendering calls a function with one argument, and compares what the agent recorded.
func checkRendering(a *application, call string, want map[string]string) {
	for argument, rendered := range want {
		a.eval(fmt.Sprintf(call, argument))
		messages := a.messages()
		require.Equal(a.t, rendered, messages[1].Attributes["arg0"], argument)
	}
}

func TestPythonSpans(t *testing.T) {
	forEachInterpreter(t, []string{"python3"}, func(t *testing.T, python string) {
		a := start(t, svc.InstrumentablePython, python, "testdata/app.py")
		target := a.attach("__main__.nested", "__main__.charge_twice", "__main__.race", "__main__.step", "__main__.charge", "__main__.ignore")
		checkNesting(a, "nested(3)", "nested(3, factor=-1)")

		long := strings.Repeat("é", 100)
		checkRendering(a, "ignore(%s)", map[string]string{
			`"text"`: "text", `None`: "None", `Decimal("1.50")`: "1.50", `[1, "two", {"three": 3.5}]`: "[1, 'two', {'three': 3.5}]",
			`Unprintable("x")`: "Unprintable(secret='x')", `[[[1]]]`: "[[<list>]]", `len`: "<builtin_function_or_method>",
			`"` + long + `"`: long[:126],
		})

		require.Equal(t, "['a', 'b']", a.eval("run(race())"))
		messages := a.messages()
		require.Equal(t, "s3 c c3 c c3 s4 c c4 c c3 s4 c c4 c c4 c e4 c4 c e4 c3 c e3", operations(messages),
			"a call must be current only while its task runs")
		for _, m := range messages {
			if m.operation == "s" && m.key != messages[0].key {
				require.Equal(t, messages[0].trace, m.trace)
				require.Equal(t, messages[0].span, m.parent)
			}
		}

		attached, err := target.AttachLiveAction(a.pid, &config.DynamicActionSpec{Function: "__main__.charge", Skip: returns("9")}, inOneMinute())
		require.NoError(t, err)
		require.Equal(t, "9", a.eval("charge(1)"))
		require.Equal(t, "9", a.messages()[1].Attributes["return0"], "a span must report the result of an action")
		require.NoError(t, attached.Close())
	})
}

func TestRubySpans(t *testing.T) {
	forEachInterpreter(t, []string{"ruby"}, func(t *testing.T, ruby string) {
		a := start(t, svc.InstrumentableRuby, ruby, "-w", "-Eutf-8:utf-8", "testdata/app.rb")
		target := a.attach("Calls.nested", "Calls.charge_twice", "Calls.show", "Calls.leave")
		checkNesting(a, "Calls.nested(3, 2)", "Calls.nested(3, -1)")

		long := strings.Repeat("é", 100)
		checkRendering(a, "Calls.show(%s)", map[string]string{
			`"text"`: "text", `nil`: "nil", `:name`: "name", `BigDecimal("1.5")`: "1.5", `[1, "two", {three: 3.5}]`: `[1, "two", {:three => 3.5}]`,
			`Unprintable.new("x")`: `Unprintable(secret="x")`, `[[[1]]]`: "[[<Array>]]", `Cart`: "<Class>", `"` + long + `"`: long[:126],
		})

		require.Equal(t, "5", a.eval("Calls.leave { break 5 }"))
		messages := a.messages()
		require.Equal(t, "s4 e4 c", operations(messages))
		require.Empty(t, messages[1].Attributes, "a block left the method without a result")

		attached, err := target.AttachLiveAction(a.pid, &config.DynamicActionSpec{Function: "Calls.show", Skip: returns("9")}, inOneMinute())
		require.NoError(t, err)
		require.Equal(t, "9", a.eval("Calls.show(1)"))
		require.Equal(t, "9", a.messages()[1].Attributes["return0"], "a span must report the result of an action")
		require.NoError(t, attached.Close())
	})
}
