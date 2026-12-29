// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreter // import "go.opentelemetry.io/obi/pkg/internal/interpreter"

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

//go:embed agent.py
var pythonAgent string

//go:embed agent.rb
var rubyAgent string

// language describes how to run code in an interpreter from outside.
type language struct {
	name string
	// oldest supported version, recognized by a function that it introduced.
	oldest, requires string
	library          string
	// perThread is set when only the thread that schedules code runs it.
	perThread bool
	// runs names what has to execute code before the agent starts.
	runs   string
	loader string
	agent  string
	// schedule makes the interpreter evaluate the C string at code when it is safe.
	schedule func(thread *remoteThread, symbols map[string]uint64, code uint64) error
}

var languages = map[svc.InstrumentableType]*language{
	svc.InstrumentablePython: {
		name: "Python", oldest: "CPython 3.8", requires: "PyConfig_InitPythonConfig", library: "libpython",
		agent: pythonAgent, runs: "the main thread",
		loader: `try:
    exec(compile(__import__("base64").b64decode("%s"), "<obi>", "exec"), {"__name__": "obi", "ENDPOINT": "%s", "TOKEN": "%x"})
except BaseException:
    pass
`,
		schedule: schedulePython,
	},
	svc.InstrumentableRuby: {
		name: "Ruby", oldest: "CRuby 3.0", requires: "rb_ractor_local_storage_value_newkey", library: "libruby",
		perThread: true, agent: rubyAgent, runs: "the process",
		loader: `begin
  Module.new.module_eval("%s".unpack1("m").force_encoding("UTF-8").prepend("ENDPOINT = '%s'; TOKEN = '%x'; "), "(obi)")
rescue Exception
end
`,
		schedule: scheduleRuby,
	},
}

func (l *language) source(endpoint string, token []byte) string {
	return fmt.Sprintf(l.loader, base64.StdEncoding.EncodeToString([]byte(l.agent)), endpoint, token)
}

func schedulePython(thread *remoteThread, symbols map[string]uint64, code uint64) error {
	addPendingCall, run := symbols["Py_AddPendingCall"], symbols["PyRun_SimpleString"]
	if addPendingCall == 0 || run == 0 {
		return errors.New("the interpreter does not export the functions that OBI needs")
	}
	failed, err := thread.call(addPendingCall, run, code)
	if err == nil && int32(failed) != 0 {
		err = errors.New("the interpreter has too many pending calls")
	}
	return err
}

func scheduleRuby(thread *remoteThread, symbols map[string]uint64, code uint64) error {
	const noFlags = 0
	run := symbols["rb_eval_string"]
	preregister, trigger := symbols["rb_postponed_job_preregister"], symbols["rb_postponed_job_trigger"]
	register := symbols["rb_postponed_job_register_one"]
	switch {
	case run != 0 && preregister != 0 && trigger != 0:
		handle, err := thread.call(preregister, noFlags, run, code)
		if err != nil {
			return err
		}
		const invalidHandle = ^uint32(0)
		if uint32(handle) == invalidHandle {
			return errors.New("the interpreter has too many postponed jobs")
		}
		_, err = thread.call(trigger, uint64(uint32(handle)))
		return err
	case run != 0 && register != 0:
		registered, err := thread.call(register, noFlags, run, code)
		if err == nil && int32(registered) == 0 {
			err = errors.New("the interpreter has too many postponed jobs")
		}
		return err
	default:
		return errors.New("the interpreter does not export the functions that OBI needs")
	}
}
