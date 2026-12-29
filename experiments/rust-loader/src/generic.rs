// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `pkg/internal/ebpf/generictracer`: kernel-side probes that
//! see the traffic of any process, whatever language it is written in.

use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, bail};
use libbpf_rs::{Iter, IterOpts, Link, MapCore, MapFlags, Object, ProgramMut, TracepointCategory};

/// `k_valid_pids_words` in `bpf/pid/types/pid_filter.h` holds one bit per pid.
const PIDS_PER_WORD: u32 = u64::BITS;

struct Kprobe {
    symbol: &'static str,
    entry: Option<&'static str>,
    exit: Option<&'static str>,
    required: bool,
}

const fn probe(
    symbol: &'static str,
    entry: Option<&'static str>,
    exit: Option<&'static str>,
    required: bool,
) -> Kprobe {
    Kprobe {
        symbol,
        entry,
        exit,
        required,
    }
}

/// `KProbes()` in generictracer.go.
#[rustfmt::skip]
const KPROBES: &[Kprobe] = &[
    probe("sys_accept", None, Some("obi_kretprobe_sys_accept4"), true),
    probe("sys_accept4", None, Some("obi_kretprobe_sys_accept4"), true),
    probe("security_socket_accept", Some("obi_kprobe_security_socket_accept"), None, true),
    probe("sys_connect", Some("obi_kprobe_sys_connect"), Some("obi_kretprobe_sys_connect"), true),
    probe("sock_recvmsg", Some("obi_kprobe_sock_recvmsg"), Some("obi_kretprobe_sock_recvmsg"), true),
    probe("tcp_connect", Some("obi_kprobe_tcp_connect"), None, true),
    probe("udp_sendmsg", Some("obi_kprobe_udp_sendmsg"), Some("obi_kretprobe_udp_sendmsg"), true),
    probe("udp_destroy_sock", Some("obi_kprobe_udp_destroy_sock"), None, false),
    probe("tcp_close", Some("obi_kprobe_tcp_close"), None, true),
    probe("sock_def_error_report", Some("obi_kprobe_sock_def_error_report"), None, true),
    probe("tcp_sendmsg", Some("obi_kprobe_tcp_sendmsg"), Some("obi_kretprobe_tcp_sendmsg"), true),
    probe("tcp_recvmsg", Some("obi_kprobe_tcp_recvmsg"), Some("obi_kretprobe_tcp_recvmsg"), true),
    probe("tcp_cleanup_rbuf", Some("obi_kprobe_tcp_cleanup_rbuf"), None, false),
    probe("sys_clone", None, Some("obi_kretprobe_sys_clone"), true),
    probe("sys_clone3", None, Some("obi_kretprobe_sys_clone"), false),
    probe("sys_exit", Some("obi_kprobe_sys_exit"), None, true),
    probe("wake_up_new_task", Some("obi_kprobe_wake_up_new_task"), None, false),
    probe("setup_new_exec", Some("obi_kprobe_setup_new_exec"), None, false),
    probe("unix_stream_recvmsg", Some("obi_kprobe_unix_stream_recvmsg"), Some("obi_kretprobe_unix_stream_recvmsg"), true),
    probe("unix_stream_sendmsg", Some("obi_kprobe_unix_stream_sendmsg"), Some("obi_kretprobe_unix_stream_sendmsg"), true),
    probe("inet_csk_listen_stop", Some("obi_kprobe_inet_csk_listen_stop"), None, true),
    probe("sys_ioctl", Some("obi_kprobe_sys_ioctl"), None, true),
];

/// Needed next to the message program that adds trace context: requests it
/// handles do not reach `tcp_sendmsg`.
#[rustfmt::skip]
const PROPAGATION_KPROBES: &[Kprobe] = &[
    probe("tcp_rate_check_app_limited", Some("obi_kprobe_tcp_rate_check_app_limited"), None, false),
    probe("tcp_sendmsg_fastopen", Some("obi_kprobe_tcp_rate_check_app_limited"), None, false),
];

/// Keeps the probes attached until dropped.
pub struct Attached {
    pub links: Vec<Link>,
    _socket_filter: OwnedFd,
}

pub fn attach(object: &Object, propagate_context: bool) -> Result<Attached> {
    let mut links = Vec::new();
    let propagation = if propagate_context {
        PROPAGATION_KPROBES
    } else {
        &[]
    };
    for kprobe in KPROBES.iter().chain(propagation) {
        for (program, retprobe) in [(kprobe.entry, false), (kprobe.exit, true)] {
            let Some(name) = program else { continue };
            match attach_kprobe(object, name, kprobe.symbol, retprobe) {
                Ok(link) => links.push(link),
                Err(err) if kprobe.required => return Err(err),
                Err(err) => eprintln!("skipping optional probe: {err:#}"),
            }
        }
    }
    links.push(
        program(object, "obi_tp_sched_process_exit")?
            .attach_tracepoint(TracepointCategory::Sched, "sched_process_exit")?,
    );
    let _socket_filter = attach_socket_filter(&program(object, "obi_socket__http_filter")?)?;
    scan_open_connections(object)?;
    Ok(Attached {
        links,
        _socket_filter,
    })
}

pub fn program<'a>(object: &'a Object, name: &str) -> Result<ProgramMut<'a>> {
    object
        .progs_mut()
        .find(|p| p.name() == name)
        .with_context(|| format!("no program {name}"))
}

fn attach_kprobe(object: &Object, name: &str, symbol: &str, retprobe: bool) -> Result<Link> {
    let program = program(object, name)?;
    match symbol.strip_prefix("sys_") {
        Some(syscall) => program.attach_ksyscall(retprobe, syscall),
        None => program.attach_kprobe(retprobe, symbol),
    }
    .with_context(|| format!("attaching {name} to {symbol}"))
}

fn attach_socket_filter(program: &ProgramMut) -> Result<OwnedFd> {
    let all_protocols = i32::from((libc::ETH_P_ALL as u16).to_be());
    // SAFETY: plain syscalls; the descriptor is checked before it is owned, and
    // the option value outlives the call.
    unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, all_protocols);
        if fd < 0 {
            bail!("packet socket: {}", std::io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let program_fd = program.as_fd().as_raw_fd();
        let result = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_BPF,
            (&raw const program_fd).cast(),
            size_of_val(&program_fd) as libc::socklen_t,
        );
        if result != 0 {
            bail!("SO_ATTACH_BPF: {}", std::io::Error::last_os_error());
        }
        Ok(socket)
    }
}

/// Connections opened before the probes are found by a tcp iterator.
fn scan_open_connections(object: &Object) -> Result<()> {
    let link = program(object, "obi_iter_tcp")?.attach_iter_with_opts(IterOpts::None)?;
    let mut output = Vec::new();
    Iter::new(&link)?.read_to_end(&mut output)?;
    Ok(())
}

pub fn allow_pid(object: &Object, pid: u32) -> Result<()> {
    let pids = object
        .maps()
        .find(|m| m.name() == "valid_pids")
        .context("no valid_pids map")?;
    let word = (pid / PIDS_PER_WORD).to_ne_bytes();
    let current = pids
        .lookup(&word, MapFlags::ANY)?
        .context("pid is past the end of valid_pids")?;
    let mut bits = u64::from_ne_bytes(current.as_slice().try_into()?);
    bits |= 1 << (pid % PIDS_PER_WORD);
    pids.update(&word, &bits.to_ne_bytes(), MapFlags::ANY)?;
    Ok(())
}
