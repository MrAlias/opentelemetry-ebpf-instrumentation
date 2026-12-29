// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `FixupSpec` in `pkg/ebpf/common`: which programs an object
//! loads on kernels without `bpf_loop`.
//!
//! libbpf offers no safe way to replace a program's instructions, so the
//! object's symbol and relocation tables are edited before it opens the file.

use anyhow::{Context, Result};
use object::{Object, ObjectSection, ObjectSymbol, ObjectSymbolTable, SectionKind};

/// `BPF_LOOP` arrived in Linux 5.17.
const BPF_LOOP_SINCE: (u32, u32) = (5, 17);
const TCP_ITERATOR_SOCKETS_SINCE: (u32, u32) = (5, 11);
/// The atomic compare-and-exchange instruction arrived in Linux 5.12.
const CMPXCHG_SINCE: (u32, u32) = (5, 12);
/// The oldest kernel whose hash maps can safely allocate at runtime.
const RUNTIME_ALLOCATION_SINCE: (u32, u32) = (6, 1);

/// Programs with a counterpart that does without `bpf_loop`.
const WITH_LEGACY: [&str; 5] = [
    "obi_continue_protocol_http",
    "obi_handle_buf_with_args",
    "obi_uprobe_writeSubset_returns",
    "obi_protocol_http2_grpc_handle_start_frame_server",
    "obi_protocol_http2_grpc_handle_start_frame_server_finalize",
];

/// Programs that only run when `bpf_loop` exists.
const LOOP_ONLY: [&str; 6] = [
    "obi_uprobe_readMimeHeader",
    "obi_uprobe_readMimeHeader_returns",
    "obi_uprobe_http1ReaderFill",
    "obi_protocol_http2_grpc_handle_start_frame_server_huffman",
    "obi_protocol_http2_grpc_handle_start_frame_server_huffscan",
    "obi_protocol_http_inherit_tp",
];

const LEGACY_SUFFIX: &str = "_legacy";

const INSN_LEN: usize = 8;
const LD_IMM64: u8 = 0x18;
/// `BPF_STX | BPF_ATOMIC`, for 4 and 8 bytes.
const ATOMIC_OPCODES: [u8; 2] = [0xc3, 0xdb];
const CMPXCHG: [u8; 4] = [0xf1, 0, 0, 0];
const R0_IS_MINUS_ONE: [u8; INSN_LEN] = [0xb7, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];

const SYM_LEN: usize = 24;
/// `st_shndx`, `st_value` and `st_size`: where a symbol's code is.
const SYM_LOCATION: std::ops::Range<usize> = 6..SYM_LEN;
const REL_LEN: usize = 16;
const SHDR_SIZE_FIELD: usize = 32;
const EHDR_SHOFF_FIELD: usize = 40;
const SHDR_LEN: usize = 64;

pub struct Kernel {
    pub has_bpf_loop: bool,
    pub runtime_map_allocation: bool,
    pub has_cmpxchg: bool,
    /// Whether tcp iterators may use the sockets they walk.
    pub has_tcp_iterator_sockets: bool,
}

impl Kernel {
    pub fn current() -> Result<Self> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
        let mut parts = release.split(|c: char| !c.is_ascii_digit());
        let mut next = || parts.next().and_then(|part| part.parse().ok());
        let version = next().zip(next()).context("unexpected kernel release")?;
        Ok(Self {
            has_bpf_loop: version >= BPF_LOOP_SINCE,
            runtime_map_allocation: version >= RUNTIME_ALLOCATION_SINCE,
            has_cmpxchg: version >= CMPXCHG_SINCE,
            has_tcp_iterator_sockets: version >= TCP_ITERATOR_SOCKETS_SINCE,
        })
    }
}

/// Points each name in `WITH_LEGACY` at its legacy code, and empties the tail
/// call slots of `LOOP_ONLY`.
pub fn without_bpf_loop(bytes: &mut [u8]) -> Result<()> {
    let edits = Edits::plan(bytes)?;
    for (a, b) in edits.swaps {
        for at in SYM_LOCATION {
            bytes.swap(a + at, b + at);
        }
    }
    if let Some((header, relocations)) = edits.tail_calls {
        let size = relocations.len() as u64;
        bytes[edits.tail_calls_at..edits.tail_calls_at + relocations.len()]
            .copy_from_slice(&relocations);
        bytes[header + SHDR_SIZE_FIELD..][..8].copy_from_slice(&size.to_le_bytes());
    }
    Ok(())
}

/// Counterpart of `DisableJavaHTTP1Atomics`: the instructions never run, but old
/// verifiers reject the unknown encoding.
pub fn without_cmpxchg(bytes: &mut [u8]) -> Result<()> {
    let programs: Vec<_> = object::File::parse(&*bytes)?
        .sections()
        .filter(|section| section.kind() == SectionKind::Text)
        .filter_map(|section| section.file_range())
        .collect();
    for (at, size) in programs {
        let code = &mut bytes[at as usize..(at + size) as usize];
        let mut instructions = code.as_chunks_mut::<INSN_LEN>().0.iter_mut();
        while let Some(instruction) = instructions.next() {
            if instruction[0] == LD_IMM64 {
                // The second half holds data, not an instruction.
                instructions.next();
            } else if ATOMIC_OPCODES.contains(&instruction[0]) && instruction[4..] == CMPXCHG {
                instruction.copy_from_slice(&R0_IS_MINUS_ONE);
            }
        }
    }
    Ok(())
}

/// Whether to load a program after `without_bpf_loop`.
pub fn loads_without_bpf_loop(name: &str) -> bool {
    // The names were swapped, so the ones that end in _legacy need bpf_loop.
    let swapped = name
        .strip_suffix(LEGACY_SUFFIX)
        .is_some_and(|base| WITH_LEGACY.contains(&base));
    !swapped && !LOOP_ONLY.contains(&name)
}

struct Edits {
    /// File offsets of the symbols to swap.
    swaps: Vec<(usize, usize)>,
    /// The section header and new contents of `.rel.maps`.
    tail_calls: Option<(usize, Vec<u8>)>,
    tail_calls_at: usize,
}

impl Edits {
    fn plan(bytes: &[u8]) -> Result<Self> {
        let elf = object::File::parse(bytes)?;
        let symbols = elf.symbol_table().context("no symbols")?;
        let symtab_at = section_at(&elf, ".symtab").context("no .symtab")?.1;
        let find = |name: &str| symbols.symbols().find(|s| s.name() == Ok(name));
        let symbol_at = |index: usize| symtab_at + index * SYM_LEN;

        let swaps = WITH_LEGACY
            .iter()
            .filter_map(|name| {
                let legacy = find(&format!("{name}{LEGACY_SUFFIX}"))?;
                let current = find(name)?;
                Some((symbol_at(current.index().0), symbol_at(legacy.index().0)))
            })
            .collect();

        let dropped: Vec<u32> = LOOP_ONLY
            .iter()
            .filter_map(|name| Some(find(name)?.index().0 as u32))
            .collect();
        let relocations = section_at(&elf, ".rel.maps");
        let tail_calls = relocations.map(|(index, at, size)| {
            let kept = bytes[at..at + size]
                .as_chunks::<REL_LEN>()
                .0
                .iter()
                .filter(|relocation| {
                    let symbol = u32::from_le_bytes(relocation[12..].try_into().unwrap());
                    !dropped.contains(&symbol)
                })
                .flatten()
                .copied()
                .collect();
            (section_header(bytes, index), kept)
        });
        Ok(Self {
            swaps,
            tail_calls,
            tail_calls_at: relocations.map_or(0, |(_, at, _)| at),
        })
    }
}

/// (index, file offset, size) of a section.
fn section_at(elf: &object::File, name: &str) -> Option<(usize, usize, usize)> {
    let section = elf.section_by_name(name)?;
    let (at, size) = section.file_range()?;
    Some((section.index().0, at as usize, size as usize))
}

fn section_header(bytes: &[u8], index: usize) -> usize {
    let table = u64::from_le_bytes(bytes[EHDR_SHOFF_FIELD..][..8].try_into().unwrap());
    table as usize + index * SHDR_LEN
}
