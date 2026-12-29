// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Ring buffer records. The layouts mirror `bpf/common` and are checked against
//! the object's BTF before any record is read.

use std::collections::HashMap;
use std::net::Ipv6Addr;

use anyhow::{Result, ensure};
use serde_json::{Value, json};

/// `event_type` in `bpf/common/event_defs.h`.
const EVENT_HTTP_REQUEST: u8 = 1;
const EVENT_KERNEL_HTTP: u8 = 6;

#[repr(C)]
#[derive(Clone, Copy)]
struct ConnectionInfo {
    s_addr: [u8; 16],
    d_addr: [u8; 16],
    s_port: u16,
    d_port: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpInfo {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_id: [u8; 8],
    ts: u64,
    flags: u8,
    pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PidInfo {
    host_pid: u32,
    user_pid: u32,
    ns: u32,
}

/// `http_info_t`, from the kernel probes.
#[repr(C)]
#[derive(Clone, Copy)]
struct HttpInfo {
    flags: u8,
    kind: u8,
    ssl: u8,
    delayed: u8,
    conn: ConnectionInfo,
    start_monotime_ns: u64,
    end_monotime_ns: u64,
    req_monotime_ns: u64,
    extra_id: u64,
    response_bytes_at_request: u64,
    tp: TpInfo,
    pid: PidInfo,
    len: u32,
    resp_len: u32,
    task_tid: u32,
    lb_req_bytes: u32,
    lb_res_bytes: u32,
    status: u16,
    buf: [u8; 256],
    has_large_buffers: u8,
    direction: u8,
    submitted: u8,
    parent_status: u8,
    event_source: u8,
    response_observation: u8,
}

const RINGBUF_HEADER_LEN: usize = 8;
pub const KERNEL_HTTP_RECORD_LEN: u32 = (size_of::<HttpInfo>() + RINGBUF_HEADER_LEN) as u32;

/// `http_request_trace_t`, from the Go uprobes.
#[repr(C)]
#[derive(Clone, Copy)]
struct HttpRequestTrace {
    kind: u8,
    is_jsonrpc: u8,
    status: u16,
    method: [u8; 7],
    scheme: [u8; 10],
    proto_major: u8,
    proto_minor: u8,
    pad: [u8; 9],
    go_start_monotime_ns: u64,
    start_monotime_ns: u64,
    end_monotime_ns: u64,
    content_length: i64,
    response_length: i64,
    path: [u8; 100],
    raw_query: [u8; 100],
    pattern: [u8; 96],
    host: [u8; 100],
    pad1: [u8; 4],
    tp: TpInfo,
    conn: ConnectionInfo,
    pid: PidInfo,
}

pub fn check_layouts(btf_sizes: &HashMap<String, usize>) -> Result<()> {
    for (name, size) in [
        ("http_info", size_of::<HttpInfo>()),
        ("http_request_trace", size_of::<HttpRequestTrace>()),
    ] {
        // An object carries the type only when one of its programs emits it.
        if let Some(actual) = btf_sizes.get(name) {
            ensure!(
                *actual == size,
                "{name} is {actual} bytes in BTF, {size} in Rust"
            );
        }
    }
    Ok(())
}

/// Turns a record into a span, or `None` for the kinds this proof does not decode.
pub fn to_span(record: &[u8]) -> Result<Option<Value>> {
    match record.first() {
        Some(&EVENT_KERNEL_HTTP) => {
            // SAFETY: HttpInfo is plain integers, valid for any bytes.
            let info: HttpInfo = unsafe { read(record)? };
            Ok(Some(kernel_http_span(&info)))
        }
        Some(&EVENT_HTTP_REQUEST) => {
            // SAFETY: HttpRequestTrace is plain integers, valid for any bytes.
            let trace: HttpRequestTrace = unsafe { read(record)? };
            Ok(Some(go_http_span(&trace)))
        }
        _ => Ok(None),
    }
}

/// # Safety
/// Every bit pattern must be a valid `T`.
unsafe fn read<T: Copy>(record: &[u8]) -> Result<T> {
    ensure!(record.len() >= size_of::<T>(), "short record");
    // SAFETY: the length was checked, and the caller vouches for the type.
    Ok(unsafe { record.as_ptr().cast::<T>().read_unaligned() })
}

fn kernel_http_span(info: &HttpInfo) -> Value {
    let request = until_nul(&info.buf);
    let mut words = request.split([' ', '\r', '\n']);
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    span(
        "generic",
        info.kind,
        method,
        path,
        info.status,
        (i64::from(info.len), i64::from(info.resp_len)),
        info.end_monotime_ns.saturating_sub(info.start_monotime_ns),
        &info.conn,
        &info.tp,
    )
}

fn go_http_span(trace: &HttpRequestTrace) -> Value {
    span(
        "go",
        trace.kind,
        &until_nul(&trace.method),
        &until_nul(&trace.path),
        trace.status,
        (trace.content_length, trace.response_length),
        trace
            .end_monotime_ns
            .saturating_sub(trace.go_start_monotime_ns),
        &trace.conn,
        &trace.tp,
    )
}

#[allow(clippy::too_many_arguments)]
fn span(
    source: &str,
    kind: u8,
    method: &str,
    path: &str,
    status: u16,
    (request_len, response_len): (i64, i64),
    duration_ns: u64,
    conn: &ConnectionInfo,
    tp: &TpInfo,
) -> Value {
    json!({
        "source": source,
        "kind": if kind == EVENT_HTTP_REQUEST { "SPAN_KIND_SERVER" } else { "SPAN_KIND_CLIENT" },
        "method": method,
        "url": path,
        "status": status,
        "contentLen": request_len,
        "responseLen": response_len,
        "durationNs": duration_ns,
        "peer": address(conn.s_addr),
        "host": address(conn.d_addr),
        "hostPort": conn.d_port,
        "traceID": hex(&tp.trace_id),
        "spanID": hex(&tp.span_id),
        "parentSpanID": hex(&tp.parent_id),
    })
}

fn until_nul(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn address(bytes: [u8; 16]) -> String {
    Ipv6Addr::from(bytes).to_canonical().to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_records_are_errors() {
        assert!(to_span(&[EVENT_KERNEL_HTTP, 0, 0]).is_err());
        assert!(to_span(&[]).unwrap().is_none());
    }
}
