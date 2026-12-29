// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/trace_parent.h>
#include <generictracer/node_dynamic.h>

static __always_inline const tp_info_t *interpreter_request_trace(u64 pid_tgid) {
    trace_key_t key = {};
    trace_key_from_pid_tid(&key);

    u8 allow_fallback = 1;
    const tp_info_pid_t *request = find_python_parent_trace(&key, pid_tgid, &allow_fallback);
    if (!request && allow_fallback) {
        request = find_puma_parent_trace(pid_tgid);
        if (!request) {
            request = find_parent_process_trace(&key);
        }
    }
    return request && request->valid ? &request->tp : NULL;
}

// The agents for Python and Ruby send the same messages as the one for Node.js, without its path
// prefix.
static __always_inline void interpreter_dynamic_event(const unsigned char *message, u64 pid_tgid) {
    unsigned char op = 0;
    if (bpf_probe_read_user(&op, sizeof(op), message)) {
        return;
    }
    const char *path = (const char *)message - k_node_dynamic_op_offset;
    handle_dynamic_call(path, pid_tgid, op, interpreter_request_trace);
}
