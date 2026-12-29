// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `pkg/internal/ebpf/tpinjector`: programs that add trace
//! context to the requests that instrumented processes send.

use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};

use anyhow::{Context, Result};
use libbpf_rs::{Link, MapCore, Object};

use crate::generic::program;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// `k_inject_http_headers` in `bpf/tpinjector/tpinjector.c`.
const INJECT_HTTP_HEADERS: u32 = 1;

/// Turns on the generic tracer's half of context propagation.
pub fn generic_constants() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("capture_header_buffer", 1_i32.to_ne_bytes().to_vec()),
        ("g_bpf_traceparent_enabled", vec![1]),
        ("g_bpf_header_propagation", vec![1]),
    ]
}

pub fn constants() -> Vec<(&'static str, Vec<u8>)> {
    vec![("inject_flags", INJECT_HTTP_HEADERS.to_ne_bytes().to_vec())]
}

/// The message program needs no link: it stays attached as long as its map.
pub fn attach(object: &Object) -> Result<Link> {
    let sockets = object
        .maps()
        .find(|m| m.name() == "sock_dir")
        .context("no sock_dir map")?;
    program(object, "obi_packet_extender")?.attach_sockmap(sockets.as_fd().as_raw_fd())?;
    let cgroup = File::open(CGROUP_ROOT)?;
    Ok(program(object, "obi_sockmap_tracker")?.attach_cgroup(cgroup.as_raw_fd())?)
}
