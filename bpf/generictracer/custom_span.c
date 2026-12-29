// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <common/trace_parent.h>

#include <maps/server_traces.h>

#include <shared/custom_span.c>

static __always_inline void native_custom_span_context(struct pt_regs *ctx,
                                                       const struct obi_usdt_spec *spec,
                                                       u8 kind,
                                                       struct custom_span_event *e) {
    (void)ctx;
    (void)spec;
    (void)kind;

    if (!e || !e->has_trace_ctx) {
        return;
    }

    trace_key_t t_key = {0};
    trace_key_from_pid_tid(&t_key);
    const tp_info_pid_t *server_tp = bpf_map_lookup_elem(&server_traces, &t_key);
    // The context can also be a client request, which the function itself sent.
    e->in_server_request =
        server_tp && server_tp->valid &&
        *(const u64 *)server_tp->tp.span_id == *(const u64 *)e->trace_ctx.span_id;
}

SEC("uprobe/obi_custom_span_start")
int GUARDED_PROG(obi_custom_span_start, struct pt_regs *, ctx) {
    return custom_span_emit(ctx, k_custom_span_kind_start, native_custom_span_context);
}

SEC("uprobe/obi_custom_span_end")
int GUARDED_PROG(obi_custom_span_end, struct pt_regs *, ctx) {
    return custom_span_emit(ctx, k_custom_span_kind_end, native_custom_span_context);
}

SEC("uprobe/obi_custom_span_event")
int GUARDED_PROG(obi_custom_span_event, struct pt_regs *, ctx) {
    return custom_span_emit(ctx, k_custom_span_kind_single, native_custom_span_context);
}

SEC("uretprobe/obi_custom_span_func_ret")
int GUARDED_PROG(obi_custom_span_func_ret, struct pt_regs *, ctx) {
    return custom_span_emit(ctx, k_custom_span_kind_end, native_custom_span_context);
}
