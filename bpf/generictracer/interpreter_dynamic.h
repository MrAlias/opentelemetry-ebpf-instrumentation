// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <common/trace_parent.h>
#include <generictracer/node_dynamic.h>

// Requests of a .NET server move between threads, so its agent names their connection instead. It
// follows the text of the message, and has no addresses when the call belongs to no request.
static __always_inline const tp_info_t *connection_request_trace(const char *path) {
    connection_info_t conn = {};
    if (bpf_probe_read_user(
            &conn, sizeof(conn), path + k_node_dynamic_payload_offset + k_node_dynamic_start_len) ||
        !conn.s_port) {
        return NULL;
    }
    sort_connection_info(&conn);
    const tp_info_pid_t *request = trace_info_for_connection(&conn, TRACE_TYPE_SERVER);
    return request && request->valid ? &request->tp : NULL;
}

static __always_inline const tp_info_t *interpreter_request_trace(u64 pid_tgid, const char *path) {
    unsigned char adopt = 0;
    bpf_probe_read_user(
        &adopt, sizeof(adopt), path + k_node_dynamic_payload_offset + k_node_dynamic_adopt_offset);
    if (adopt == '2') {
        return connection_request_trace(path);
    }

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

// The agents for Python, Ruby and .NET send the same messages as the one for Node.js, without its path
// prefix.
static __always_inline void interpreter_dynamic_event(const unsigned char *message, u64 pid_tgid) {
    unsigned char op = 0;
    if (bpf_probe_read_user(&op, sizeof(op), message)) {
        return;
    }
    const char *path = (const char *)message - k_node_dynamic_op_offset;
    handle_dynamic_call(path, pid_tgid, op, interpreter_request_trace);
}
