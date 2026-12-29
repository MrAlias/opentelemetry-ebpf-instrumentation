// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `pkg/internal/goexec` and `pkg/internal/ebpf/gotracer`, for
//! net/http: function addresses from the target's ELF, its
//! return instructions, and the struct offsets of its Go version.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, Mnemonic};
use libbpf_rs::{Link, MapCore, MapFlags, Object as BpfObject, UprobeOpts};
use object::{Architecture, Object, ObjectSection, ObjectSymbol, SymbolKind};
use serde_json::Value;

use crate::generic::program;

/// The table the Go agent embeds, so both agents use the same offsets.
const OFFSETS: &str = include_str!("../../../pkg/internal/goexec/offsets.json");

/// Declares the slots of the offsets table. The compiler drops the enum from the
/// object's BTF, so the header is the only place that has it.
const OFFSETS_HEADER: &str = include_str!("../../../bpf/gotracer/go_offsets.h");

/// The enum starts at 1.
const FIRST_SLOT: usize = 1;

const X86_BITS: u32 = 64;
/// `RET`, which returns to the link register.
const ARM_RET: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6];

/// Linux's internal dev_t reserves its lower 20 bits for the minor number.
const KERNEL_MINOR_BITS: u32 = 20;

struct GoProbe {
    symbol: &'static str,
    entry: Option<&'static str>,
    exit: Option<&'static str>,
}

/// The HTTP/1 rows of `GoProbes()` in gotracer.go. The client ones also carry
/// the trace context that a server on the same host picks up.
#[rustfmt::skip]
const PROBES: &[GoProbe] = &[
    GoProbe { symbol: "runtime.newproc1", entry: Some("obi_uprobe_runtime_newproc1"), exit: Some("obi_uprobe_runtime_newproc1_return") },
    GoProbe { symbol: "net/http.serverHandler.ServeHTTP", entry: Some("obi_uprobe_ServeHTTP"), exit: None },
    GoProbe { symbol: "net/http.(*response).finishRequest", entry: None, exit: Some("obi_uprobe_ServeHTTPReturns") },
    GoProbe { symbol: "net/http.(*conn).readRequest", entry: Some("obi_uprobe_readRequestStart"), exit: Some("obi_uprobe_readRequestReturns") },
    GoProbe { symbol: "net/http.(*response).WriteHeader", entry: Some("obi_uprobe_http2ResponseWriterStateWriteHeader"), exit: None },
    GoProbe { symbol: "net/http.(*conn).serve", entry: Some("obi_uprobe_connServe"), exit: Some("obi_uprobe_connServeRet") },
    GoProbe { symbol: "net.(*netFD).Read", entry: Some("obi_uprobe_netFdRead"), exit: Some("obi_uprobe_netFdReadRet") },
    GoProbe { symbol: "net.(*netFD).Write", entry: Some("obi_uprobe_netFdWrite"), exit: None },
    GoProbe { symbol: "net.(*netFD).Close", entry: Some("obi_uprobe_netFdClose"), exit: None },
    GoProbe { symbol: "net/http.(*Transport).roundTrip", entry: Some("obi_uprobe_roundTrip"), exit: Some("obi_uprobe_roundTripReturn") },
    GoProbe { symbol: "net/http.(*persistConn).roundTrip", entry: Some("obi_uprobe_persistConnRoundTrip"), exit: None },
    GoProbe { symbol: "net/http.persistConnWriter.Write", entry: Some("obi_uprobe_persistConnWriterWrite"), exit: None },
];

const HEADER_PROBE: GoProbe = GoProbe {
    symbol: "net/textproto.readMIMEHeader",
    entry: Some("obi_uprobe_readMimeHeader"),
    exit: None,
};

/// Reads the headers one by one, for kernels without `bpf_loop`.
const LEGACY_HEADER_PROBE: GoProbe = GoProbe {
    symbol: "net/textproto.(*Reader).readContinuedLineSlice",
    entry: None,
    exit: Some("obi_uprobe_readContinuedLineSliceReturns"),
};

/// (struct, field, slot of the offsets table), from structmembers.go.
#[rustfmt::skip]
const FIELDS: &[(&str, &str, &str)] = &[
    ("net/http.Request", "URL", "url_ptr_pos"),
    ("net/http.Request", "Method", "method_ptr_pos"),
    ("net/http.Request", "ContentLength", "content_length_ptr_pos"),
    ("net/http.Request", "Header", "req_header_ptr_pos"),
    ("net/http.Request", "ProtoMajor", "req_proto_major_pos"),
    ("net/http.Request", "ProtoMinor", "req_proto_minor_pos"),
    ("net/url.URL", "Path", "path_ptr_pos"),
    ("net/url.URL", "RawQuery", "raw_query_ptr_pos"),
    ("net/url.URL", "Host", "host_ptr_pos"),
    ("net/url.URL", "Scheme", "scheme_ptr_pos"),
    ("net/http.Response", "StatusCode", "status_code_ptr_pos"),
    ("net/http.Response", "ContentLength", "response_length_ptr_pos"),
    ("net/http.Response", "ProtoMajor", "resp_proto_major_pos"),
    ("net/http.Response", "ProtoMinor", "resp_proto_minor_pos"),
    ("net/http.persistConn", "conn", "pc_conn_pos"),
    ("net/http.persistConn", "tlsState", "pc_tls_pos"),
    ("net/http.conn", "rwc", "c_rwc_pos"),
    ("net/http.conn", "tlsState", "c_tls_pos"),
    ("net.TCPConn", "conn", "net_conn_pos"),
    ("net.conn", "fd", "conn_fd_pos"),
    ("net.netFD", "laddr", "fd_laddr_pos"),
    ("net.netFD", "raddr", "fd_raddr_pos"),
    ("net.TCPAddr", "IP", "tcp_addr_ip_ptr_pos"),
    ("net.TCPAddr", "Port", "tcp_addr_port_ptr_pos"),
    ("net/textproto.Reader", "R", "text_reader_r_pos"),
    ("bufio.Reader", "buf", "buf_reader_buf_pos"),
    ("bufio.Reader", "w", "buf_reader_w_pos"),
    ("bufio.Reader", "r", "buf_reader_r_pos"),
];

struct Function {
    entry: u64,
    returns: Vec<u64>,
}

pub fn attach(bpf: &BpfObject, pid: u32, has_bpf_loop: bool) -> Result<Vec<Link>> {
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let binary = std::fs::read(&path)?;
    let elf = object::File::parse(&*binary)?;

    let version = go_version(&elf)?;
    write_offsets(bpf, &File::open(&path)?, version)?;

    let mut links = Vec::new();
    let header_probe = if has_bpf_loop {
        &HEADER_PROBE
    } else {
        &LEGACY_HEADER_PROBE
    };
    for probe in PROBES.iter().chain([header_probe]) {
        let function = find_function(&elf, &binary, probe.symbol)?;
        // A return probe would corrupt the stack that Go moves, so each RET
        // instruction gets an entry probe instead.
        let entries = probe.entry.iter().map(|name| (*name, function.entry));
        let exits = probe
            .exit
            .iter()
            .flat_map(|name| function.returns.iter().map(move |at| (*name, *at)));
        for (name, offset) in entries.chain(exits) {
            let link = program(bpf, name)?
                .attach_uprobe_with_opts(-1, &path, offset as usize, UprobeOpts::default())
                .with_context(|| format!("attaching {name} to {}", probe.symbol))?;
            links.push(link);
        }
    }
    Ok(links)
}

pub fn is_go(pid: u32) -> Result<bool> {
    let binary = std::fs::read(format!("/proc/{pid}/exe"))?;
    let elf = object::File::parse(&*binary)?;
    Ok(elf.section_by_name(".go.buildinfo").is_some())
}

/// The build info header is 32 bytes, then the version as a varint-prefixed string.
fn go_version<'a>(elf: &object::File<'a>) -> Result<&'a str> {
    const HEADER_LEN: usize = 32;
    let info = elf
        .section_by_name(".go.buildinfo")
        .context("not a Go binary")?
        .data()?;
    let len = *info.get(HEADER_LEN).context("truncated build info")? as usize;
    let version = info
        .get(HEADER_LEN + 1..HEADER_LEN + 1 + len)
        .context("truncated Go version")?;
    std::str::from_utf8(version)?
        .strip_prefix("go")
        .context("unexpected Go version")
}

fn find_function(elf: &object::File, binary: &[u8], name: &str) -> Result<Function> {
    let symbol = elf
        .symbols()
        .find(|s| s.kind() == SymbolKind::Text && s.name() == Ok(name))
        .with_context(|| format!("no symbol {name}"))?;
    let text = elf.section_by_name(".text").context("no .text")?;
    let (text_offset, _) = text.file_range().context(".text has no data")?;
    let entry = symbol.address() - text.address() + text_offset;
    let code = binary
        .get(entry as usize..(entry + symbol.size()) as usize)
        .context("function is outside the file")?;

    let returns = match elf.architecture() {
        Architecture::X86_64 => x86_returns(code, entry),
        Architecture::Aarch64 => arm_returns(code, entry),
        other => bail!("unsupported architecture {other:?}"),
    };
    Ok(Function { entry, returns })
}

fn x86_returns(code: &[u8], entry: u64) -> Vec<u64> {
    Decoder::with_ip(X86_BITS, code, entry, DecoderOptions::NONE)
        .into_iter()
        .filter(|instruction| instruction.mnemonic() == Mnemonic::Ret)
        .map(|instruction| instruction.ip())
        .collect()
}

fn arm_returns(code: &[u8], entry: u64) -> Vec<u64> {
    code.as_chunks::<{ ARM_RET.len() }>()
        .0
        .iter()
        .zip((entry..).step_by(ARM_RET.len()))
        .filter(|(instruction, _)| **instruction == ARM_RET)
        .map(|(_, at)| at)
        .collect()
}

fn write_offsets(bpf: &BpfObject, exe: &File, version: &str) -> Result<()> {
    let tracked: Value = serde_json::from_str(OFFSETS)?;
    let map = bpf
        .maps()
        .find(|m| m.name() == "go_offsets_map")
        .context("no go_offsets_map")?;
    let slots = slots();
    let mut table = vec![0_u64; map.value_size() as usize / size_of::<u64>()];
    for (type_name, field, name) in FIELDS {
        let slot = slots
            .iter()
            .position(|slot| slot == name)
            .and_then(|index| table.get_mut(index + FIRST_SLOT))
            .with_context(|| format!("no slot {name}"))?;
        *slot = field_offset(&tracked, type_name, field, version)
            .with_context(|| format!("no offset for {type_name}.{field} in Go {version}"))?;
    }

    let metadata = exe.metadata()?;
    let device = u64::from(libc::major(metadata.dev())) << KERNEL_MINOR_BITS
        | u64::from(libc::minor(metadata.dev()));
    let key = [device.to_ne_bytes(), metadata.ino().to_ne_bytes()].concat();
    let value: Vec<u8> = table.iter().flat_map(|v| v.to_ne_bytes()).collect();

    map.update(&key, &value, MapFlags::ANY)?;
    Ok(())
}

/// The enumerators of `go_offset_const`, in order.
fn slots() -> Vec<&'static str> {
    OFFSETS_HEADER
        .lines()
        .skip_while(|line| !line.starts_with("typedef enum"))
        .skip(1)
        .take_while(|line| !line.starts_with('}'))
        .filter_map(|line| line.trim().strip_prefix('_'))
        .filter_map(|line| line.split([',', ' ']).next())
        .collect()
}

/// The last offset recorded at or before `version`.
fn field_offset(tracked: &Value, type_name: &str, field: &str, version: &str) -> Option<u64> {
    let version = release(version);
    tracked["data"][type_name][field]["offsets"]
        .as_array()?
        .iter()
        .rfind(|entry| entry["since"].as_str().map(release) <= Some(version))?["offset"]
        .as_u64()
}

fn release(version: &str) -> (u32, u32, u32) {
    let mut parts = version
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_match_the_header() {
        let slots = slots();
        assert_eq!(slots.first(), Some(&"conn_fd_pos"));
        assert_eq!(slots.last(), Some(&"last_go_offset"));
        for (_, _, name) in FIELDS {
            assert!(slots.contains(name), "{name}");
        }
    }

    #[test]
    fn offsets_follow_the_go_version() {
        let tracked: Value = serde_json::from_str(OFFSETS).unwrap();
        let raw_query = |v| field_offset(&tracked, "net/url.URL", "RawQuery", v);
        assert_eq!(raw_query("1.25.9"), Some(96));
        assert_eq!(raw_query("1.26.0"), Some(88));
        assert_eq!(raw_query("1.27.5"), Some(88));
        assert_eq!(raw_query("1.16.0"), None);
    }
}
